"""Inspect a Qiskit backend and exercise a public circuit on IBM's local model."""
from __future__ import annotations

from .nano_target import check_isa, target_digest


def probe(live_backend: str | None = None):
    from qiskit import QuantumCircuit, transpile
    from qiskit_ibm_runtime import QiskitRuntimeService
    from qiskit_ibm_runtime.fake_provider import FakeFez

    backend = QiskitRuntimeService().backend(live_backend) if live_backend else FakeFez()
    circuit = QuantumCircuit(1, 1, name="protocol_q_public_probe")
    circuit.x(0)
    circuit.measure(0, 0)
    isa = transpile(circuit, backend, seed_transpiler=7, optimization_level=1)
    check_isa(isa, backend.target)
    result = {"backend": backend.name, "target_digest": target_digest(backend.target),
              "instruction_count": len(isa.data), "mode": "live-compile" if live_backend else "local-simulation"}
    if not live_backend:
        from qiskit_ibm_runtime import SamplerV2
        sampled = SamplerV2(mode=backend).run([isa], shots=32).result()[0]
        result["counts"] = sampled.data.c.get_counts()
    return result
