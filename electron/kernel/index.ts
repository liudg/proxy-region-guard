export {
  allocateFreeLoopbackPort,
  checkKernelPidAlive,
  inspectKernelProcessIdentity,
  isDualLoopbackPortBindable,
  isLoopbackUdpPortBindable,
  isNamedPipeAbsent,
  isPersistedLeaseProvenStale,
  type KernelLease,
  type KernelProcessInspection,
  PortOwnershipError,
  PortOwnershipLookupError,
  type SavedChannel,
  verifyCore,
} from './kernelConfig';
export { PrivateKernel, PrivateProxyService } from './privateKernel';
