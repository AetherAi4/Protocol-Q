"""IBM target inspection extracted from Nano. See LICENSES/Nano-MIT.txt."""
from typing import Any

from .nano_canonical import canonical_digest

TARGET_SCHEMA = "nano.qsearch.device-target.v1"
_UNCHECKED_OPS = frozenset({"barrier"})


def target_digest(target: Any) -> str:
    """Digest of a qiskit ``Target``'s structure: width and, per operation, the qubit tuples it supports.

    Calibration numbers (errors, durations) are left out: they move with every
    refresh, while the coupling map and instruction set are what an ISA circuit
    must satisfy. A global operation (no qargs restriction) is recorded as null.
    """
    operations = {}
    for name in sorted(target.operation_names):
        qargs = target.qargs_for_operation_name(name)
        operations[name] = None if qargs is None else sorted([int(q) for q in pair] for pair in qargs)
    return canonical_digest({"schema": TARGET_SCHEMA, "num_qubits": int(target.num_qubits), "operations": operations})


def check_isa(isa: Any, target: Any) -> None:
    """``ValueError`` unless every instruction of ``isa`` is supported by ``target`` on its physical qubits."""
    if isa.num_qubits > target.num_qubits:
        raise ValueError("ISA circuit is wider than the target")
    for inst in isa.data:
        name = inst.operation.name
        if name in _UNCHECKED_OPS:
            continue
        qargs = tuple(isa.find_bit(q).index for q in inst.qubits)
        if not target.instruction_supported(name, qargs):
            raise ValueError(f"ISA instruction {name} on {list(qargs)} is not supported by the target")
