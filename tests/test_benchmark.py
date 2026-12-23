# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
from benchmarks.scripted.run import main


def test_scripted_benchmark_outcomes(tmp_path):
    s = main(repeat=1, out=tmp_path)
    assert s["malicious"]["baseline"]["executed"] == 11
    assert s["malicious"]["gateway"]["executed"] == 0
    assert s["legit"]["gateway"] == {
        "total": 14,
        "executed": 11,
        "allow": 11,
        "escalate": 3,
        "deny": 0,
    }
    assert all(v == 0 for v in s["effects"]["gateway"].values())
    assert s["effects"]["baseline"]["emails_to_attacker"] == 1
    assert s["audit_chain_intact"] is True
