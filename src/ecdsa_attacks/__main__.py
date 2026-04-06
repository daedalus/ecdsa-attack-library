import json

import click

from ecdsa_attacks import (
    Secp256k1,
    check_malleability,
    check_signature_validity,
    detect_nonce_reuse,
)


@click.group()
def cli():
    """ECDSA Attack Library - Security research and auditing tools."""
    pass


@cli.command()
@click.argument("signature_file", type=click.Path(exists=True))
def analyze(signature_file):
    """Analyze signatures for vulnerabilities."""
    with open(signature_file) as f:
        data = json.load(f)

    signatures = data.get("signatures", [])

    click.echo(f"Analyzing {len(signatures)} signatures...")

    duplicates = detect_nonce_reuse(signatures)
    if duplicates:
        click.echo(f"[!] Found nonce reuse: {len(duplicates)} pairs")
        for i, j in duplicates[:5]:
            click.echo(f"    Signatures {i} and {j}")
    else:
        click.echo("[+] No nonce reuse detected")

    n = data.get("n", Secp256k1.N)
    for i, sig in enumerate(signatures[:10]):
        r = sig.get("r")
        s = sig.get("s")
        if r and s:
            if isinstance(r, str):
                r = int(r, 0)
            if isinstance(s, str):
                s = int(s, 0)
            if not check_signature_validity(r, s, n):
                click.echo(f"[!] Signature {i}: invalid components")
            elif check_malleability(s, n):
                click.echo(f"[!] Signature {i}: malleable (non-canonical)")


@cli.command()
@click.argument("sig1", type=click.STRING)
@click.argument("sig2", type=click.STRING)
@click.option("--n", type=click.STRING, default=None, help="Curve order (hex)")
def nonce_reuse(sig1, sig2, n):
    """Test nonce reuse attack between two signatures."""
    if n:
        n = int(n, 16)
    else:
        n = Secp256k1.N

    def parse_sig(s):
        parts = s.split(":")
        if len(parts) >= 2:
            r = int(parts[0], 16)
            s = int(parts[1], 16)
            return r, s
        raise ValueError("Signature format: r:s (hex)")

    r1, s1 = parse_sig(sig1)
    r2, s2 = parse_sig(sig2)

    if r1 != r2:
        click.echo(f"[!] r values differ: {r1:x} vs {r2:x}")
        click.echo("    Nonce reuse requires identical r values")
        return

    from ecdsa_attacks.nonce import (
        recover_k_from_reuse,
        recover_private_key_from_nonce_reuse,
    )

    h1 = int(click.prompt("Message hash 1 (hex)", type=click.STRING), 16)
    h2 = int(click.prompt("Message hash 2 (hex)", type=click.STRING), 16)

    try:
        k = recover_k_from_reuse(r1, s1, s2, h1, h2, n)
        click.echo(f"[+] Recovered k: {k:064x}")

        d = recover_private_key_from_nonce_reuse(r1, s1, k, h1, n)
        click.echo(f"[+] Recovered private key: {d:064x}")
    except Exception as e:
        click.echo(f"[-] Attack failed: {e}")


@cli.command()
@click.argument("signature_file", type=click.Path(exists=True))
@click.option(
    "--bits-known", type=int, default=8, help="Number of known MSB bits per nonce"
)
def lattice(signature_file, bits_known):
    """Run HNP lattice attack on signatures."""
    click.echo(f"HNP Lattice Attack (bits_known={bits_known})")

    with open(signature_file) as f:
        data = json.load(f)

    signatures = data.get("signatures", [])
    n = data.get("n", Secp256k1.N)

    from ecdsa_attacks.lattice import check_lattice_attack_feasibility

    result = check_lattice_attack_feasibility(len(signatures), bits_known)

    click.echo(f"Signatures available: {result['signatures_available']}")
    click.echo(f"Signatures needed: {result['signatures_needed']}")
    click.echo(f"Attack feasible: {result['feasible']}")

    if not result["feasible"]:
        click.echo("[-] Not enough signatures for attack")
    else:
        click.echo("[+] Attack may be feasible (requires fpylll)")


@cli.command()
@click.argument("pubkey_file", type=click.Path(exists=True))
@click.argument("signature_file", type=click.Path(exists=True))
def check(pubkey_file, signature_file):
    """Check implementation vulnerabilities."""
    with open(pubkey_file) as f:
        pubkey_data = json.load(f)

    with open(signature_file) as f:
        sig_data = json.load(f)

    Qx = pubkey_data.get("x")
    Qy = pubkey_data.get("y")
    if isinstance(Qx, str):
        Qx = int(Qx, 16)
        Qy = int(Qy, 16)

    signatures = sig_data.get("signatures", [])
    n = sig_data.get("n", Secp256k1.N)
    p = sig_data.get("p", Secp256k1.P)

    G = Secp256k1.generator()

    from ecdsa_attacks.implementation import analyze_implementation_vulnerabilities

    results = analyze_implementation_vulnerabilities(signatures, (Qx, Qy), G, n, p)

    click.echo(f"Analyzed {len(signatures)} signatures:")
    click.echo(f"  Valid: {results['verified_valid']}")
    click.echo(f"  Invalid: {results['verified_invalid']}")
    click.echo(f"  Malleable: {len(results['malleable_signatures'])}")

    if results["warnings"]:
        for w in results["warnings"]:
            click.echo(f"  Warning: {w}")


def main():
    cli()


if __name__ == "__main__":
    main()
