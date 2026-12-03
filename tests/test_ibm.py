import pytest

from protocol_q.nano_target import check_isa, target_digest


def test_nano_target_identity_and_isa():
    pytest.importorskip("qiskit")
    from qiskit import QuantumCircuit
    from qiskit.circuit.library import XGate
    from qiskit.transpiler import Target

    target = Target(num_qubits=1)
    target.add_instruction(XGate())
    circuit = QuantumCircuit(1)
    circuit.x(0)
    check_isa(circuit, target)
    assert target_digest(target).startswith("sha256:")
    circuit.h(0)
    with pytest.raises(ValueError, match="not supported"):
        check_isa(circuit, target)


def test_ibm_local_sampler():
    pytest.importorskip("qiskit_ibm_runtime")
    pytest.importorskip("qiskit_aer")
    from protocol_q.ibm import probe

    result = probe()
    assert result["mode"] == "local-simulation"
    assert sum(result["counts"].values()) == 32
    assert len(result["target_digest"]) == 71
