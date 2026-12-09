#include "seadsa/OrdinaryValueFlow.hh"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Analysis/AliasAnalysis.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>

using namespace llvm;

namespace {
using Slots = SmallPtrSet<const AllocaInst *, 4>;

std::string hash(StringRef bytes) {
  return toHex(SHA256::hash(arrayRefFromStringRef(bytes)), true);
}

// A linked module's textual IR can be much larger than the original bitcode.
class SHA256Stream final : public raw_ostream {
  SHA256 digest;
  uint64_t position = 0;

  void write_impl(const char *data, size_t size) override {
    digest.update(StringRef(data, size));
    position += size;
  }
  uint64_t current_pos() const override { return position; }

public:
  std::string finish() {
    flush();
    return toHex(digest.final(), true);
  }
};

std::string fingerprint(const Module &module) {
  SHA256Stream stream;
  module.print(stream, nullptr);
  return stream.finish();
}

std::string operand(const Value &value) {
  std::string text;
  raw_string_ostream out(text);
  value.printAsOperand(out, false);
  return out.str();
}

std::string shallowType(const Type &type) {
  if (type.isPointerTy()) return "ptr";
  if (type.isFloatTy()) return "f32";
  if (type.isDoubleTy()) return "f64";
  std::string text;
  raw_string_ostream out(text);
  type.print(out);
  return out.str();
}

bool simplePointerLoad(const LoadInst &load) {
  return load.isSimple() && load.getType()->isPointerTy();
}

/// Only recognize exact zero-offset addresses. A cycle in SSA address
/// formation, a cast or a GEP requires an independent proof of representation.
bool collectSlots(const Value *ptr, Slots &slots,
                  SmallPtrSetImpl<const Value *> &active,
                  SmallPtrSetImpl<const Value *> &finished, unsigned depth) {
  if (const auto *allocation = dyn_cast<AllocaInst>(ptr)) {
    slots.insert(allocation);
    return true;
  }
  if (finished.contains(ptr)) return true;
  if (depth == 64 || !active.insert(ptr).second) return false;
  auto collect = [&](const Value *operand) {
    return collectSlots(operand, slots, active, finished, depth + 1);
  };
  bool known = false;
  if (const auto *select = dyn_cast<SelectInst>(ptr)) {
    known = collect(select->getTrueValue()) && collect(select->getFalseValue());
  } else if (const auto *phi = dyn_cast<PHINode>(ptr)) {
    known = phi->getNumIncomingValues() != 0;
    for (const Value *incoming : phi->incoming_values())
      if (!collect(incoming)) {
        known = false;
        break;
      }
  }
  active.erase(ptr);
  if (known) finished.insert(ptr);
  return known;
}

bool collectSlots(const Value *ptr, Slots &slots) {
  SmallPtrSet<const Value *, 8> active, finished;
  return collectSlots(ptr, slots, active, finished, 0);
}

/// Restrict storage to a single entry-frame object, with no unknown clobbers,
/// partial writes, copies, volatility, ordered effects, or escape.
bool closedSlot(const AllocaInst &slot, TypeSize width, const DataLayout &dl) {
  if (slot.getParent() != &slot.getFunction()->getEntryBlock() ||
      slot.isArrayAllocation() || slot.isUsedWithInAlloca() ||
      slot.isSwiftError() || dl.isNonIntegralPointerType(slot.getType()) ||
      !slot.getAllocatedType()->isSized() ||
      dl.getTypeAllocSize(slot.getAllocatedType()) != width)
    return false;

  SmallPtrSet<const Value *, 16> visited;
  SmallVector<const Value *, 16> work{&slot};
  while (!work.empty()) {
    const Value *address = work.pop_back_val();
    if (!visited.insert(address).second) continue;
    for (const Use &use : address->uses()) {
      const User *user = use.getUser();
      if (const auto *load = dyn_cast<LoadInst>(user)) {
        if (!load->isSimple() || !load->getType()->isSized() ||
            dl.getTypeStoreSize(load->getType()) != width)
          return false;
      } else if (const auto *store = dyn_cast<StoreInst>(user)) {
        if (&use != &store->getOperandUse(StoreInst::getPointerOperandIndex()) ||
            !store->isSimple() || !store->getValueOperand()->getType()->isSized() ||
            dl.getTypeStoreSize(store->getValueOperand()->getType()) != width)
          return false;
        Slots destinations;
        if (!collectSlots(store->getPointerOperand(), destinations))
          return false;
      } else if (const auto *select = dyn_cast<SelectInst>(user)) {
        if (&use == &select->getOperandUse(0)) return false;
        work.push_back(select);
      } else if (isa<PHINode>(user)) {
        work.push_back(cast<Value>(user));
      } else {
        return false;
      }
    }
  }
  return true;
}

struct LoadResult {
  SmallVector<const StoreInst *, 4> candidates;
  SmallVector<const StoreInst *, 2> exclusions;
  SmallVector<const StoreInst *, 2> representation;
  SmallVector<const Value *, 4> targets;
  const char *coverage = "ineligible-load";
  bool complete = false;
  bool unknown = true;
};

void addCandidate(const StoreInst &store, LoadResult &result) {
  if (!is_contained(result.candidates, &store))
    result.candidates.push_back(&store);
}

bool collectReachingStores(const LoadInst &load, const AllocaInst &slot,
                           LoadResult &result) {
  // Treat the initial partial scan separately. When a back edge reaches the
  // load's block, its *entire* previous iteration precedes the current load.
  SmallVector<const BasicBlock *, 16> work;
  SmallPtrSet<const BasicBlock *, 16> visited;
  auto scan = [&](const BasicBlock *block, BasicBlock::const_iterator end) {
    while (end != block->begin()) {
      const Instruction &instruction = *--end;
      if (&instruction == &slot) return false;
      const auto *store = dyn_cast<StoreInst>(&instruction);
      if (!store) continue;
      Slots destinations;
      if (!collectSlots(store->getPointerOperand(), destinations) ||
          !destinations.contains(&slot))
        continue;
      addCandidate(*store, result);
      if (destinations.size() == 1) return true;
    }
    for (const BasicBlock *pred : predecessors(block)) work.push_back(pred);
    return !pred_empty(block);
  };

  bool initialized = scan(load.getParent(), load.getIterator());
  while (!work.empty()) {
    const BasicBlock *block = work.pop_back_val();
    if (!visited.insert(block).second) continue;
    if (!scan(block, block->end())) initialized = false;
  }
  return initialized;
}

Expected<const Instruction *> resolve(const Function &function,
                                      const json::Object *coordinates) {
  if (!coordinates)
    return createStringError(inconvertibleErrorCode(), "missing coordinates");
  auto block = coordinates->getInteger("block_index");
  auto instruction = coordinates->getInteger("instruction_index");
  if (!block || !instruction || *block < 0 || *instruction < 0 ||
      static_cast<uint64_t>(*block) >= function.size())
    return createStringError(inconvertibleErrorCode(), "invalid block coordinates");
  const BasicBlock &bb = *std::next(function.begin(), *block);
  if (static_cast<uint64_t>(*instruction) >= bb.size())
    return createStringError(inconvertibleErrorCode(), "invalid instruction coordinates");
  return &*std::next(bb.begin(), *instruction);
}

bool boundEndpoint(const Function &function, const Value &ptr,
                   const Type &accessType, const json::Object &coordinates) {
  if (coordinates.getString("access") != shallowType(accessType) ||
      coordinates.getString("pointer_operand") != operand(ptr) ||
      !coordinates.getString("source_binding"))
    return false;
  const auto *origin = coordinates.getObject("pointer_origin");
  if (!origin || origin->getString("function") != function.getName()) return false;
  if (const auto *arg = dyn_cast<Argument>(&ptr))
    return origin->getString("kind") == "argument" &&
           origin->getInteger("argument_index") == arg->getArgNo();
  if (origin->getString("kind") != "instruction") return false;
  auto actual = resolve(function, origin);
  if (!actual) {
    consumeError(actual.takeError());
    return false;
  }
  return *actual == &ptr;
}

std::optional<std::string> firstLayoutCell(const json::Object *bound,
                                           unsigned depth = 0) {
  if (!bound || depth == 64) return std::nullopt;
  const auto kind = bound->getString("kind");
  if (kind == "ptr") return "ptr";
  if (kind == "top") return "";
  if (kind == "prod") {
    auto left = firstLayoutCell(bound->getObject("left"), depth + 1);
    if (!left || !left->empty()) return left;
    return firstLayoutCell(bound->getObject("right"), depth + 1);
  }
  const auto width = bound->getInteger("width");
  if (!width || *width < 0) return std::nullopt;
  if (kind == "bits" && *width == 0) return "";
  if (!*width) return std::nullopt;
  if (kind == "float") return "f" + std::to_string(*width);
  if (kind == "int" || kind == "bits") return "i" + std::to_string(*width);
  return std::nullopt;
}

bool validWitness(const json::Object &fact, const json::Object &load) {
  const auto *bound = load.getObject("bound");
  const auto *layout = fact.getArray("layout_witness");
  if (!bound || bound->getString("kind") != "ptr" || !layout || layout->empty())
    return false;
  const auto *first = (*layout)[0].getAsObject();
  if (!first) return false;
  const auto witnessKind = firstLayoutCell(first);
  const auto boundKind = firstLayoutCell(bound->getObject("target"));
  const auto access = load.getString("access");
  return witnessKind && boundKind && access && *witnessKind == *boundKind &&
         *witnessKind == *access && fact.getString("store_access") != *access;
}

bool closedOriginalRoot(const Function &function) {
  if (function.isDeclaration() || function.isVarArg() ||
      function.hasPersonalityFn() || function.hasGC())
    return false;
  for (const Instruction &inst : instructions(function)) {
    if (inst.hasMetadata()) return false;
    for (const Use &use : inst.operands())
      if (isa<GlobalValue, ConstantExpr, BlockAddress>(use.get())) return false;
    if (const auto *load = dyn_cast<LoadInst>(&inst)) {
      if (!load->isSimple()) return false;
      continue;
    }
    if (const auto *store = dyn_cast<StoreInst>(&inst)) {
      if (!store->isSimple()) return false;
      continue;
    }
    switch (inst.getOpcode()) {
    case Instruction::Alloca:
    case Instruction::Br:
    case Instruction::Ret:
    case Instruction::PHI:
    case Instruction::Select:
    case Instruction::ICmp:
    case Instruction::FCmp:
    case Instruction::Add:
    case Instruction::Sub:
    case Instruction::Mul:
    case Instruction::And:
    case Instruction::Or:
    case Instruction::Xor:
    case Instruction::ZExt:
    case Instruction::SExt:
    case Instruction::Trunc:
    case Instruction::FPToSI:
    case Instruction::FPToUI:
    case Instruction::SIToFP:
    case Instruction::UIToFP:
    case Instruction::FAdd:
    case Instruction::FSub:
    case Instruction::FMul:
      break;
    default:
      return false;
    }
  }
  return true;
}

struct Position {
  unsigned block;
  unsigned instruction;
};

json::Object location(const Function &function, Position position) {
  return json::Object{{"function", function.getName()},
          {"block_index", position.block},
          {"instruction_index", position.instruction}};
}

bool boundedObject(const Value *target, const Function *function,
                   LocationSize size, const DataLayout &dl) {
  const auto *object = dyn_cast<AllocaInst>(target);
  if (!object || object->getFunction() != function ||
      object->getParent() != &function->getEntryBlock() ||
      object->isArrayAllocation() || object->isUsedWithInAlloca() ||
      object->isSwiftError() || !size.hasValue() || !size.isPrecise() ||
      !object->getAllocatedType()->isSized() ||
      dl.isNonIntegralPointerType(object->getType()))
    return false;
  TypeSize capacity = dl.getTypeAllocSize(object->getAllocatedType());
  return !capacity.isScalable() && size.getValue() && size.getValue() <= capacity.getFixedValue();
}
} // namespace

namespace seadsa {
struct OrdinaryValueFlow::State {
  Module &module;
  const std::string original;
  bool valid = true;
  DenseMap<const LoadInst *, SmallPtrSet<const StoreInst *, 4>> facts;
  mutable DenseMap<const LoadInst *, LoadResult> results;

  explicit State(Module &module) : module(module), original(fingerprint(module)) {}

  LoadResult evaluate(const LoadInst &load) const {
    LoadResult result;
    if (!simplePointerLoad(load)) return result;
    const DataLayout &dl = module.getDataLayout();
    TypeSize width = dl.getTypeStoreSize(load.getType());
    if (dl.isNonIntegralPointerType(load.getType())) return result;
    Slots slots;
    result.coverage = "uncovered-address";
    if (!collectSlots(load.getPointerOperand(), slots)) return result;
    result.coverage = "uncovered-slot-use";
    for (const AllocaInst *slot : slots)
      if (!closedSlot(*slot, width, dl)) return result;

    result.coverage = "enumerated";
    result.complete = true;
    result.unknown = false;
    for (const AllocaInst *slot : slots)
      if (!collectReachingStores(load, *slot, result)) result.unknown = true;

    auto entries = facts.find(&load);
    for (const StoreInst *store : result.candidates) {
      const Value *target = store->getValueOperand();
      bool exclude = entries != facts.end() && entries->second.contains(store);
      if (exclude) result.exclusions.push_back(store);
      // The checked conclusion concerns whole-cell flow. A differently typed
      // LLVM store could still supply representation bytes, which this overlay
      // does not turn into a positive pointer target even under an exclusion.
      if (target->getType() != load.getType()) {
        result.representation.push_back(store);
        result.unknown = true;
        continue;
      }
      if (exclude) continue;
      if (isa<UndefValue>(target) || isa<ConstantPointerNull>(target)) {
        result.unknown = true;
        continue;
      }
      if (!is_contained(result.targets, target)) result.targets.push_back(target);
    }
    return result;
  }

  const LoadResult &get(const LoadInst &load) const {
    auto found = results.find(&load);
    if (found != results.end()) return found->second;
    return results.try_emplace(&load, evaluate(load)).first->second;
  }
};

OrdinaryValueFlow::OrdinaryValueFlow(std::unique_ptr<State> state)
    : m_state(std::move(state)) {}
OrdinaryValueFlow::~OrdinaryValueFlow() = default;

Expected<std::shared_ptr<OrdinaryValueFlow>>
OrdinaryValueFlow::create(Module &module, StringRef input, StringRef sidecar) {
  auto state = std::make_unique<State>(module);
  auto invalid = [](const char *message) {
    return createStringError(inconvertibleErrorCode(), "%s", message);
  };
  if (!sidecar.empty()) {
    auto payload = MemoryBuffer::getFile(sidecar);
    if (!payload) return errorCodeToError(payload.getError());
    auto parsed = json::parse((*payload)->getBuffer());
    if (!parsed) return parsed.takeError();
    const auto *object = parsed->getAsObject();
    if (input == "-") return invalid("ordinary-value-flow sidecar requires a file input");
    auto bytes = MemoryBuffer::getFile(input);
    if (!bytes) return errorCodeToError(bytes.getError());
    if (!object || object->getString("schema") != "seatypist-ordinary-value-flow-v1" ||
        object->getString("input_sha256") != hash((*bytes)->getBuffer()))
      return invalid("ordinary-value-flow sidecar input or layout mismatch");
    const auto *exclusions = object->getArray("exclusions");
    if (!exclusions) return invalid("ordinary-value-flow sidecar lacks exclusions");
    SmallVector<const json::Object *, 4> envelopes;
    if (const auto *roots = object->getArray("root_envelopes")) {
      for (const auto &value : *roots) {
        const auto *envelope = value.getAsObject();
        if (!envelope)
          return invalid("ordinary-value-flow root envelope must be an object");
        envelopes.push_back(envelope);
      }
    } else if (!exclusions->empty()) {
      envelopes.push_back(object);
    }
    if (!envelopes.empty()) {
      LLVMContext context;
      SMDiagnostic diagnostic;
      auto snapshot = parseIR((*bytes)->getMemBufferRef(), diagnostic, context);
      if (!snapshot || fingerprint(*snapshot) != state->original)
        return invalid("ordinary-value-flow parsed module differs from the hashed input");
    }
    DenseSet<const Function *> coveredRoots;
    const int64_t definitionCount = llvm::count_if(module, [](const Function &function) {
      return !function.isDeclaration();
    });
    size_t flattened = 0;
    for (const json::Object *envelope : envelopes) {
      auto root = envelope->getString("root");
      const Function *function = root ? module.getFunction(*root) : nullptr;
      const auto *coverage = envelope->getObject("coverage");
      const auto *admission = envelope->getObject("admission");
      const auto *rootFacts = envelope->getArray("exclusions");
      if (envelope->getString("schema") != "seatypist-ordinary-value-flow-v1" ||
          envelope->getString("input_sha256") != object->getString("input_sha256") ||
          envelope->getString("theorem") !=
              "SeaTypist.Draft.Inference.Proof.inferCheckedModule_no_confused_value_flow" ||
          !coverage || coverage->getString("status") != "covered" ||
          !admission || admission->getString("status") != "admitted" ||
          admission->getString("precision") != "certifiedExactUpperBound" ||
          !envelope->getObject("checked_artifacts") || !function ||
          !rootFacts || rootFacts->empty() ||
          envelope->getString("data_layout") != module.getDataLayoutStr() ||
          envelope->getString("target_triple") != module.getTargetTriple() ||
          !module.getModuleInlineAsm().empty() ||
          !closedOriginalRoot(*function) || !coveredRoots.insert(function).second)
        return invalid("ordinary-value-flow lacks exact covered program evidence");
      if (coverage->getString("scope") == "closed-original-root") {
        if (coverage->getInteger("original_definition_count") != definitionCount ||
            coverage->getInteger("checked_definition_count") != 1 ||
            coverage->getBoolean("unknown_suppliers_retained") != true)
          return invalid("ordinary-value-flow root coverage differs");
      } else if (module.size() != 1 || !module.global_empty() ||
                 !module.alias_empty() || !module.ifunc_empty()) {
        return invalid("ordinary-value-flow lacks a closed-root bridge");
      }

      for (const auto &entry : *rootFacts) {
        if (flattened >= exclusions->size() || entry != (*exclusions)[flattened++])
          return invalid("ordinary-value-flow flattened exclusions differ");
        const auto *fact = entry.getAsObject();
        if (!fact || fact->getString("function") != *root ||
            fact->getString("proof") != "counterexample-all-access-at" ||
            fact->getString("failed_endpoint") != "load" ||
            fact->getInteger("bit_offset") != 0)
          return invalid("invalid ordinary-value-flow proof record");
        const auto *storeEndpoint = fact->getObject("store");
        const auto *loadEndpoint = fact->getObject("load");
        auto storeInst = resolve(*function, storeEndpoint);
        if (!storeInst) return storeInst.takeError();
        auto loadInst = resolve(*function, loadEndpoint);
        if (!loadInst) return loadInst.takeError();
        const auto *store = dyn_cast<StoreInst>(*storeInst);
        const auto *load = dyn_cast<LoadInst>(*loadInst);
        if (!store || !store->isSimple() || !load || !load->isSimple() ||
            load->getType()->isIntegerTy(8) ||
            !store->getValueOperand()->getType()->isSized() ||
            !load->getType()->isSized() ||
            module.getDataLayout().getTypeStoreSize(store->getValueOperand()->getType()) !=
                module.getDataLayout().getTypeStoreSize(load->getType()) ||
            fact->getString("store_access") != shallowType(*store->getValueOperand()->getType()) ||
            !boundEndpoint(*function, *store->getPointerOperand(),
                           *store->getValueOperand()->getType(), *storeEndpoint) ||
            !boundEndpoint(*function, *load->getPointerOperand(),
                           *load->getType(), *loadEndpoint) ||
            !validWitness(*fact, *loadEndpoint))
          return invalid("ordinary-value-flow access or witness mismatch");
        if (!state->facts[load].insert(store).second)
          return invalid("duplicate ordinary-value-flow exclusion");
      }
    }
    if (flattened != exclusions->size())
      return invalid("ordinary-value-flow exclusions lack a root envelope");
  }
  return std::shared_ptr<OrdinaryValueFlow>(new OrdinaryValueFlow(std::move(state)));
}

bool OrdinaryValueFlow::validateUnchanged() {
  if (m_state->valid && m_state->original != fingerprint(m_state->module)) {
    m_state->valid = false;
    m_state->facts.clear();
    m_state->results.clear();
  }
  return m_state->valid;
}

bool OrdinaryValueFlow::provesNoAlias(const MemoryLocation &left,
                                     const MemoryLocation &right) const {
  if (!m_state->valid) return false;
  const auto *load = dyn_cast<LoadInst>(left.Ptr);
  const auto *otherLoad = dyn_cast<LoadInst>(right.Ptr);
  if (!load) {
    if (!otherLoad) return false;
    return provesNoAlias(right, left);
  }
  const Function *function = load->getFunction();
  if (function->getParent() != &m_state->module ||
      (otherLoad && otherLoad->getFunction() != function))
    return false;
  const auto &dl = m_state->module.getDataLayout();
  SmallVector<const Value *, 4> otherTargets;
  if (otherLoad) {
    const auto &other = m_state->get(*otherLoad);
    if (other.unknown || other.targets.empty()) return false;
    otherTargets = other.targets;
  } else {
    otherTargets.push_back(right.Ptr);
  }
  const auto &first = m_state->get(*load);
  if (first.unknown || first.targets.empty()) return false;
  for (const Value *a : first.targets)
    for (const Value *b : otherTargets)
      if (a == b || !boundedObject(a, function, left.Size, dl) ||
          !boundedObject(b, function, right.Size, dl))
        return false;
  return true;
}

void OrdinaryValueFlow::report(raw_ostream &out) const {
  // Evaluate proof sites even if the evaluator asked no AA query about them.
  for (const auto &entry : m_state->facts) m_state->get(*entry.first);
  json::Array loads;
  if (m_state->results.empty()) {
    out << json::Value(json::Object{{"valid", m_state->valid},
                                    {"loads", std::move(loads)}})
        << '\n';
    return;
  }
  for (const auto &function : m_state->module) {
    DenseMap<const Instruction *, Position> positions;
    SmallVector<const LoadInst *, 16> observed;
    unsigned blockIndex = 0;
    for (const auto &block : function) {
      unsigned instructionIndex = 0;
      for (const auto &inst : block) {
        if (isa<StoreInst>(inst))
          positions.try_emplace(&inst, Position{blockIndex, instructionIndex});
        if (auto *load = dyn_cast<LoadInst>(&inst)) {
          if (m_state->results.count(load)) {
            observed.push_back(load);
            positions.try_emplace(load, Position{blockIndex, instructionIndex});
          }
        }
        ++instructionIndex;
      }
      ++blockIndex;
    }
    auto sortedSites = [&](ArrayRef<const StoreInst *> stores) {
      SmallVector<const StoreInst *, 4> sorted(stores.begin(), stores.end());
      llvm::sort(sorted, [&](const StoreInst *a, const StoreInst *b) {
        Position left = positions.lookup(a);
        Position right = positions.lookup(b);
        return std::tie(left.block, left.instruction) <
               std::tie(right.block, right.instruction);
      });
      json::Array sites;
      for (const StoreInst *store : sorted)
        sites.push_back(location(function, positions.lookup(store)));
      return sites;
    };
    for (const auto *load : observed) {
      const auto &result = m_state->results.find(load)->second;
      auto row = location(function, positions.lookup(load));
      row["load_operand"] = operand(*load);
      row["coverage"] = result.coverage;
      row["complete"] = result.complete;
      row["unknown"] = result.unknown;
      row["candidates"] = sortedSites(result.candidates);
      row["excluded"] = sortedSites(result.exclusions);
      row["representation_unknowns"] = sortedSites(result.representation);
      SmallVector<const StoreInst *, 4> retained;
      for (const StoreInst *store : result.candidates)
        if (!is_contained(result.exclusions, store)) retained.push_back(store);
      row["retained_whole_cell_suppliers"] = sortedSites(retained);
      SmallVector<const StoreInst *, 2> outside;
      auto supplied = m_state->facts.find(load);
      if (supplied != m_state->facts.end())
        for (const StoreInst *store : supplied->second)
          if (!is_contained(result.candidates, store)) outside.push_back(store);
      row["outside_candidates"] = sortedSites(outside);
      json::Array targets;
      for (const Value *target : result.targets)
        targets.push_back(operand(*target));
      row["targets"] = std::move(targets);
      loads.push_back(std::move(row));
    }
  }
  out << json::Value(json::Object{{"valid", m_state->valid},
                                  {"loads", std::move(loads)}})
      << '\n';
}

} // namespace seadsa
