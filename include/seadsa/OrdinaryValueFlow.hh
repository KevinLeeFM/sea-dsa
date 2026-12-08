#pragma once

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"

#include <memory>

namespace llvm {
class MemoryLocation;
class Module;
class raw_ostream;
} // namespace llvm

namespace seadsa {

/// Demand-driven reaching-value information for closed ordinary stack slots.
/// The optional sidecar is an output of the trusted checked producer. Import
/// verifies its binding to the original input, rather than rerunning inference.
class OrdinaryValueFlow {
  struct State;
  std::unique_ptr<State> m_state;

  explicit OrdinaryValueFlow(std::unique_ptr<State> state);

public:
  ~OrdinaryValueFlow();

  static llvm::Expected<std::shared_ptr<OrdinaryValueFlow>>
  create(llvm::Module &module, llvm::StringRef input,
         llvm::StringRef sidecar = "");

  /// Call after any preprocessing scheduled between import and alias queries.
  /// A changed module disables the overlay and clears its cached results.
  bool validateUnchanged();

  bool provesNoAlias(const llvm::MemoryLocation &left,
                     const llvm::MemoryLocation &right) const;

  /// Report supplied proof sites and the loads queried by alias analysis.
  void report(llvm::raw_ostream &out) const;
};
} // namespace seadsa
