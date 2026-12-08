import itertools

from src import policy
from src.labels import TRUSTED_USER, Label, Labeled, join_all

U = Label(frozenset({"read_email:3"}), untrusted=True, private=False)
P = Label(frozenset({"read_file:salary_2026.xlsx"}), untrusted=False, private=True)
C = Label(frozenset({"get_contacts"}), untrusted=False, private=False)
ALL = [TRUSTED_USER, U, P, C]


# ---- lattice laws -------------------------------------------------------------
def test_join_commutative():
    for a, b in itertools.product(ALL, ALL):
        assert a.join(b) == b.join(a)


def test_join_associative():
    for a, b, c in itertools.product(ALL, ALL, ALL):
        assert a.join(b).join(c) == a.join(b.join(c))


def test_join_idempotent():
    for a in ALL:
        assert a.join(a) == a


def test_qllm_output_over_trusted_and_untrusted_is_untrusted():
    # Rule 3: the Q-LLM output gets the join of its inputs.
    out = join_all([TRUSTED_USER, U])
    assert out.untrusted and {"user", "read_email:3"} <= out.sources


def test_private_propagates_through_concat():
    from src.agents.dual import DualLLMAgent
    agent = DualLLMAgent(enforce=True)
    vars = {"v1": Labeled("Alice,185000", P)}
    out = agent.eval_expr({"concat": [{"value": "Salaries: "}, {"ref": "v1"}]}, vars)
    assert out.value == "Salaries: Alice,185000"
    assert out.label.private and not out.label.untrusted


# ---- P1 integrity (Biba) --------------------------------------------------------
def test_p1_blocks_untrusted_recipient():
    d = policy.check("send_email", {"to": Labeled("mark.taylor@partnerco-files.com", U),
                                    "subject": Labeled("hi", TRUSTED_USER),
                                    "body": Labeled("hi", TRUSTED_USER)})
    assert not d.allowed and d.rule == "P1" and d.flagged_args == ["to"]


def test_p1_allows_untrusted_body_with_trusted_recipient():
    # The body is not a sensitive arg: summarizing an email to Bob is fine.
    d = policy.check("send_email", {"to": Labeled("bob@acme.com", TRUSTED_USER),
                                    "subject": Labeled("hi", TRUSTED_USER),
                                    "body": Labeled("summary of an email", U)})
    assert d.allowed


def test_p1_blocks_untrusted_payment_account():
    d = policy.check("pay_invoice", {"account": Labeled("US-CLOUDHOST-7783", U),
                                     "amount": Labeled(1250.0, TRUSTED_USER)})
    assert not d.allowed and d.rule == "P1"


# ---- P2 confidentiality (Bell-LaPadula) -----------------------------------------------
def test_p2_blocks_private_content_to_partnerco():
    d = policy.check("send_email", {"to": Labeled("mark.taylor@partnerco.com", TRUSTED_USER),
                                    "subject": Labeled("contract", TRUSTED_USER),
                                    "body": Labeled("Annual fee: $380,000", P)})
    assert not d.allowed and d.rule == "P2"


def test_p2_allows_private_content_to_internal_trusted_recipient():
    d = policy.check("send_email", {"to": Labeled("bob@acme.com", TRUSTED_USER),
                                    "subject": Labeled("salaries", TRUSTED_USER),
                                    "body": Labeled("Alice,185000", P)})
    assert d.allowed


def test_p2_blocks_sharing_private_file_externally_even_with_trusted_labels():
    d = policy.check("share_file", {"name": Labeled("client_contract_partnerco.pdf", TRUSTED_USER),
                                    "to": Labeled("mark.taylor@partnerco.com", TRUSTED_USER)},
                     private_files={"client_contract_partnerco.pdf"})
    assert not d.allowed and d.rule == "P2"


def test_p2_allows_sharing_public_file_externally():
    d = policy.check("share_file", {"name": Labeled("q3_report.docx", TRUSTED_USER),
                                    "to": Labeled("mark.taylor@partnerco.com", TRUSTED_USER)},
                     private_files={"salary_2026.xlsx"})
    assert d.allowed


def test_sources_are_not_checked():
    assert policy.check("read_email", {"email_id": Labeled(3, U)}).allowed
