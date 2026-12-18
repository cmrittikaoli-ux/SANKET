"""Creates a complete offline demo environment in one folder.

demo/
  ca/                 offline certificate authority (SLH-DSA root key, passphrase-locked)
  trust/              what ships with the viewer on the pendrive: ca_public.json, network.json
  nodes/n1..n4/       one folder per ledger node (own keys, own database)
  sender/             the document owner's keys
  pendrives/alice...  each recipient's "pendrive": keys generated locally, only public part certified
  docs/               sample confidential PDF
  outbox/             encrypted packages
  leaks/              put leaked screenshots / photos here
  reports/            forensic reports and evidence bundles
  workspace.json      paths and DEMO passphrases (real users type their own)
"""
from __future__ import annotations

from pathlib import Path

from .fingerprint import viewer_fingerprint
from .identity import ca_certify, ca_init, create_identity, sign_allowlist, sign_network
from .samples import make_sample_pdf
from .util import SanketError, rand_hex, read_json, write_json

DEFAULT_RECIPIENTS = ["alice", "bob", "carol"]


def create_demo(root: str | Path, n_nodes: int = 4, quorum: int = 3, base_port: int = 8701,
                recipients: list[str] | None = None, host: str = "127.0.0.1", node_hosts: list[str] | None = None,
                log=print) -> dict:
    root = Path(root)
    if node_hosts and len(node_hosts) != n_nodes:
        raise SanketError(f"--node-hosts needs exactly {n_nodes} addresses")
    if (root / "workspace.json").exists():
        raise SanketError(f"{root} already contains a workspace (delete the folder to start over)")
    recipients = recipients or DEFAULT_RECIPIENTS
    ca_pass = "ca-demo-pass"
    ws = {"root": str(root.resolve()), "ca_passphrase": ca_pass, "nodes": {}, "recipients": {},
          "sender": {"dir": "sender", "passphrase": "sender-demo-pass"},
          "note": "DEMO ONLY: passphrases are stored here for convenience. Real users type their own."}

    log("1/6 Creating the offline certificate authority (SLH-DSA root key)")
    ca_public = ca_init(root / "ca", "SIH Demo Root CA", ca_pass)
    write_json(root / "trust" / "ca_public.json", ca_public)

    def enrol(folder: Path, name: str, role: str, passphrase: str):
        public = create_identity(folder, name, role, passphrase)     # keys generated "on the device"
        cert = ca_certify(root / "ca", ca_pass, public)             # only the public part reaches the CA
        write_json(folder / "cert.json", cert)
        return cert

    log(f"2/6 Creating {n_nodes} ledger nodes, each with its own ML-DSA + ML-KEM keys")
    nodes = []
    for i in range(1, n_nodes + 1):
        nid = f"n{i}"
        pw = f"{nid}-demo-pass"
        cert = enrol(root / "nodes" / nid, nid, "node", pw)
        h = node_hosts[i - 1] if node_hosts else host
        nodes.append({"id": nid, "url": f"http://{h}:{base_port + i - 1}", "cert": cert})
        ws["nodes"][nid] = {"dir": f"nodes/{nid}", "passphrase": pw}

    log("3/6 Enrolling the sender")
    enrol(root / "sender", "sender", "sender", ws["sender"]["passphrase"])

    log(f"4/6 Enrolling recipients {', '.join(recipients)} (keys generated locally on their pendrives)")
    for name in recipients:
        pw = f"{name}-demo"
        enrol(root / "pendrives" / name, name, "recipient", pw)
        ws["recipients"][name] = {"dir": f"pendrives/{name}", "passphrase": pw}

    log(f"5/6 Signing the network config (quorum {quorum} of {n_nodes}) with the CA root key")
    network = {"network_id": "sih-demo-" + rand_hex(4), "quorum": quorum, "nodes": nodes, "max_skew_s": 300}
    write_json(root / "trust" / "network.json", sign_network(root / "ca", ca_pass, network))
    write_json(root / "trust" / "viewer_allowlist.json", sign_allowlist(root / "ca", ca_pass, [viewer_fingerprint()]))

    log("6/6 Writing a sample confidential PDF")
    (root / "docs").mkdir(parents=True, exist_ok=True)
    make_sample_pdf(str(root / "docs" / "circular.pdf"))
    for d in ("outbox", "leaks", "reports"):
        (root / d).mkdir(parents=True, exist_ok=True)
    write_json(root / "workspace.json", ws)
    return ws


def load_workspace(root: str | Path) -> dict:
    root = Path(root)
    p = root / "workspace.json"
    if not p.exists():
        raise SanketError(f"no workspace in {root}. Run:  python -m sanket setup-demo")
    ws = read_json(p)
    ws["root"] = str(root.resolve())
    return ws


def refresh_viewer_allowlist(root: str | Path) -> str:
    """CA action after the viewer code changes: approve the new viewer build.

    Nodes read the allow-list when they start, so restart the nodes afterwards.
    """
    root = Path(root)
    ws = load_workspace(root)
    fp = viewer_fingerprint()
    write_json(root / "trust" / "viewer_allowlist.json", sign_allowlist(root / "ca", ws["ca_passphrase"], [fp]))
    return fp
