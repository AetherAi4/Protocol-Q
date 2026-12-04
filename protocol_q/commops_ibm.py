"""Carry one comm-ops briefing through a Qiskit backend as a basis-state readout."""
from __future__ import annotations

from collections import Counter

from .commops import BRIEFING_BITS, from_bits, to_bits
from .nano_target import check_isa, target_digest


def send_briefing(data: bytes, live_backend: str | None = None, shots: int = 64, seed: int = 7):
    """Prepare the 96 briefing bits with X gates, compile for the target, sample, and return
    the per-bit majority readout with the target digest. Without `live_backend` this runs on
    IBM's local FakeFez model with its noise; no IBM service is contacted."""
    from qiskit import QuantumCircuit, transpile
    from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2
    from qiskit_ibm_runtime.fake_provider import FakeFez

    bits = to_bits(data)
    if len(bits) != BRIEFING_BITS:
        raise ValueError("A briefing is exactly 96 bits")
    if live_backend:
        backend = sampler_mode = QiskitRuntimeService().backend(live_backend)
    else:
        from qiskit_aer import AerSimulator
        backend = FakeFez()
        # 96 qubits will not fit a state vector. The readout circuit has no entangling gates,
        # so a matrix-product-state simulation carrying the device noise model handles it.
        sampler_mode = AerSimulator.from_backend(backend, method="matrix_product_state",
                                                 seed_simulator=seed)
    circuit = QuantumCircuit(BRIEFING_BITS, BRIEFING_BITS, name="protocol_q_commops_briefing")
    for position, bit in enumerate(bits):
        if bit:
            circuit.x(position)
    circuit.measure(range(BRIEFING_BITS), range(BRIEFING_BITS))
    isa = transpile(circuit, backend, seed_transpiler=seed, optimization_level=1)
    check_isa(isa, backend.target)
    counts = SamplerV2(mode=sampler_mode).run([isa], shots=shots).result()[0].data.c.get_counts()
    ones = Counter()
    for word, count in counts.items():
        for position, char in enumerate(reversed(word)):   # Qiskit prints clbit 0 last
            if char == "1":
                ones[position] += count
    read = [1 if 2 * ones[p] > shots else 0 for p in range(BRIEFING_BITS)]
    exact = counts.get("".join(str(b) for b in reversed(bits)), 0)
    return {"backend": backend.name, "mode": "live" if live_backend else "local-simulation",
            "target_digest": target_digest(backend.target), "shots": shots,
            "exact_shots": exact, "bit_errors_after_majority": sum(a != b for a, b in zip(bits, read)),
            "received": from_bits(read)}
