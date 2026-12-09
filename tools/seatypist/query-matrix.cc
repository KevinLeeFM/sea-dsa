// Evaluate the study's fixed population of ordinary load/store location pairs.
// Output is streamed so the reader never needs to retain a quadratic matrix.
#include "seadsa/InitializePasses.hh"
#include "seadsa/OrdinaryValueFlow.hh"
#include "seadsa/SeaDsaAliasAnalysis.hh"
#include "seadsa/SeaDsaAnalysis.hh"
#include "seadsa/support/RemovePtrToInt.hh"
#include "llvm/ADT/SetVector.h"
#include "llvm/Analysis/BasicAliasAnalysis.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/InitializePasses.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/SourceMgr.h"

using namespace llvm;

namespace {
cl::opt<bool> UseFlow("use-value-flow", cl::desc("Enable the LLVM-only supplier overlay"));
cl::opt<std::string> Facts("value-flow-facts", cl::desc("Checked supplier exclusions"));
cl::opt<std::string> Evidence("value-flow-report", cl::desc("Write supplier-use evidence"));
cl::opt<bool> ShareModuleAA(
    "query-shared-module-aa",
    cl::desc("Reuse one lazy SeaDSA module result across the fixed query roster"));

enum class Mode { SeaDSA, Basic, Combined, DefaultSeaDSA };
cl::opt<std::string> Input(cl::Positional, cl::Required, cl::desc("LLVM IR"));
cl::opt<Mode> Pipeline("query-aa", cl::Required,
  cl::values(clEnumValN(Mode::SeaDSA, "seadsa", "SeaDSA alone"),
             clEnumValN(Mode::Basic, "basic", "BasicAA alone"),
             clEnumValN(Mode::Combined, "combined", "SeaDSA then BasicAA"),
             clEnumValN(Mode::DefaultSeaDSA, "default-seadsa",
                        "LLVM default AA with SeaDSA appended")));

class SharedSeaDsaResult : public AAResultBase {
  seadsa::SeaDsaAAResult &Analysis;

public:
  explicit SharedSeaDsaResult(seadsa::SeaDsaAAResult &Analysis)
      : Analysis(Analysis) {}

  AliasResult alias(const MemoryLocation &Left, const MemoryLocation &Right,
                    AAQueryInfo &Query, const Instruction *Context) {
    return Analysis.alias(Left, Right, Query, Context);
  }
};

// The observer never mutates LLVM after preparing the module. Only its SeaDSA
// graph is shared. The function AA pipeline and query context remain local.
class SharedSeaDsaAA : public AnalysisInfoMixin<SharedSeaDsaAA> {
  friend AnalysisInfoMixin<SharedSeaDsaAA>;
  static AnalysisKey Key;
  std::unique_ptr<seadsa::SeaDsaAAResult> &Analysis;
  std::shared_ptr<const seadsa::OrdinaryValueFlow> Flow;

public:
  using Result = SharedSeaDsaResult;

  SharedSeaDsaAA(std::unique_ptr<seadsa::SeaDsaAAResult> &Analysis,
                 std::shared_ptr<const seadsa::OrdinaryValueFlow> Flow)
      : Analysis(Analysis), Flow(std::move(Flow)) {}

  Result run(Function &Function, FunctionAnalysisManager &Manager) {
    if (!Analysis)
      Analysis = std::make_unique<seadsa::SeaDsaAAResult>(
          seadsa::SeaDsaAA(Flow).run(Function, Manager));
    return SharedSeaDsaResult(*Analysis);
  }
};

AnalysisKey SharedSeaDsaAA::Key;

char encode(AliasResult answer) {
  switch (answer) {
  case AliasResult::NoAlias: return 'N';
  case AliasResult::MustAlias: return 'M';
  case AliasResult::PartialAlias: return 'P';
  case AliasResult::MayAlias: return 'm';
  }
  llvm_unreachable("unrecognized LLVM alias answer");
}

uint64_t reportFunction(Function &function, AAResults &aa) {
  using Key = std::pair<const Value *, Type *>;
  SetVector<Key> keys;
  DenseMap<Key, AAMDNodes> tags;
  for (auto &instruction : instructions(function)) {
    Key key;
    if (auto *load = dyn_cast<LoadInst>(&instruction))
      key = {load->getPointerOperand(), load->getType()};
    else if (auto *store = dyn_cast<StoreInst>(&instruction))
      key = {store->getPointerOperand(), store->getValueOperand()->getType()};
    else
      continue;
    if (keys.insert(key))
      tags[key] = instruction.getAAMetadata();
    else
      tags[key] = tags[key].intersect(instruction.getAAMetadata());
  }

  json::Array coordinates;
  std::vector<MemoryLocation> locations;
  auto &layout = function.getParent()->getDataLayout();
  for (auto &key : keys) {
    std::string operand, type;
    raw_string_ostream operandOS(operand), typeOS(type);
    key.first->printAsOperand(operandOS, false);
    key.second->print(typeOS);
    TypeSize size = layout.getTypeStoreSize(key.second);
    coordinates.push_back(json::Object{{"operand", operand}, {"type", type},
      {"minimum_bytes", size.getKnownMinValue()}, {"scalable", size.isScalable()}});
    locations.emplace_back(key.first, LocationSize::precise(size),
      Pipeline == Mode::DefaultSeaDSA ? tags[key] : AAMDNodes{});
  }

  outs() << json::Value(json::Object{{"function", function.getName()},
                                     {"locations", std::move(coordinates)}}) << '\n';
  for (size_t i = 1; i < locations.size(); ++i) {
    std::string answers;
    answers.reserve(i);
    for (size_t j = 0; j < i; ++j)
      answers.push_back(encode(aa.alias(locations[i], locations[j])));
    outs() << answers << '\n';
  }
  const uint64_t count = locations.size();
  return count * (count ? count - 1 : 0) / 2;
}
} // namespace

int main(int argc, char **argv) {
  cl::ParseCommandLineOptions(argc, argv, "SeaDSA alias-query evidence\n");
  LLVMContext context;
  SMDiagnostic diagnostic;
  auto module = parseIRFile(Input, diagnostic, context);
  if (!module) {
    diagnostic.print(argv[0], errs());
    return 1;
  }

  std::shared_ptr<seadsa::OrdinaryValueFlow> flow;
  if (UseFlow || !Facts.empty()) {
    auto result = seadsa::OrdinaryValueFlow::create(*module, Input, Facts);
    if (!result) {
      logAllUnhandledErrors(result.takeError(), errs(), "value-flow input: ");
      return 1;
    }
    flow = std::move(*result);
  }
  auto &registry = *PassRegistry::getPassRegistry();
  initializeAnalysis(registry);
  initializeRemovePtrToIntPass(registry);
  legacy::PassManager preparation;
  preparation.add(seadsa::createRemovePtrToIntPass());
  preparation.run(*module);
  if (flow) flow->validateUnchanged();

  std::unique_ptr<seadsa::SeaDsaAAResult> sharedAnalysis;
  PassBuilder builder;
  LoopAnalysisManager loops;
  FunctionAnalysisManager functions;
  CGSCCAnalysisManager sccs;
  ModuleAnalysisManager modules;
  functions.registerPass([&] {
    AAManager manager;
    if (Pipeline == Mode::DefaultSeaDSA)
      manager = builder.buildDefaultAAPipeline();
    if (Pipeline != Mode::Basic) {
      if (ShareModuleAA)
        manager.registerFunctionAnalysis<SharedSeaDsaAA>();
      else
        manager.registerFunctionAnalysis<seadsa::SeaDsaAA>();
    }
    if (Pipeline == Mode::Basic || Pipeline == Mode::Combined)
      manager.registerFunctionAnalysis<BasicAA>();
    return manager;
  });
  functions.registerPass([&] { return seadsa::SeaDsaAA(flow); });
  functions.registerPass([&] { return SharedSeaDsaAA(sharedAnalysis, flow); });
  modules.registerPass([] { return seadsa::AllocWrapInfoAnalysis(); });
  modules.registerPass([] { return seadsa::DsaLibFuncInfoAnalysis(); });
  builder.registerModuleAnalyses(modules);
  builder.registerCGSCCAnalyses(sccs);
  builder.registerFunctionAnalyses(functions);
  builder.registerLoopAnalyses(loops);
  builder.crossRegisterProxies(loops, functions, sccs, modules);
  modules.getResult<seadsa::AllocWrapInfoAnalysis>(*module);
  modules.getResult<seadsa::DsaLibFuncInfoAnalysis>(*module);
  uint64_t queries = 0, definitions = 0;
  for (auto &function : *module) {
    if (function.isDeclaration()) continue;
    queries += reportFunction(function, functions.getResult<AAManager>(function));
    // SeaDSA's per-function result can own a whole-module graph. Release it
    // after its last query rather than retaining every function's graph.
    functions.clear(function, function.getName());
    ++definitions;
  }
  if (flow && !Evidence.empty()) {
    std::error_code error;
    raw_fd_ostream report(Evidence, error);
    if (error) { errs() << error.message() << '\n'; return 1; }
    flow->report(report);
    report.close();
    if (report.has_error()) return 1;
  }
  outs() << json::Value(json::Object{{"definitions", definitions},
                                     {"queries", queries}}) << '\n';
}

