# Kit Seguro

**An open security baseline for organizations without a security team.**
Kit Seguro tells small institutions, in Portuguese, what software they run, what is being exploited today, and what to fix first.

> Status: **early prototype (December 2026)**. This repository contains the first working piece: a command-line scanner that produces a prioritized, plain-language report. The roadmap below describes what comes next.

![Example report](docs/relatorio-exemplo.png)

*Example report generated from the test fixtures in `tests/fixtures/` (hand-written from public advisories, not a real scan).*

[Versão em português abaixo](#em-português)

---

## The problem

Municipalities, small public agencies, NGOs, clinics, schools and SMEs in Cabo Verde, and across Portuguese-speaking Africa, run digital services with one or two generalist technicians and no security staff. When a critical vulnerability is published, they usually cannot answer three basic questions:

1. Are we affected?
2. How urgent is it?
3. What exactly do we do?

Excellent open-source tools exist (OSV-Scanner, Dependency-Track), but they are built for professional application-security teams, in English. Kit Seguro is the last mile for everyone else.

## What the prototype does today

```
kit-seguro scan ./my-project
```

1. Runs Google's [OSV-Scanner](https://github.com/google/osv-scanner) on a project folder or container image.
2. Checks every finding against the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalogue.
3. Sorts everything into three plain-language priorities:

| Level | Meaning |
|---|---|
| 🔴 **Agir hoje** (act today) | Known to be exploited by attackers, or critical (CVSS ≥ 9) |
| 🟠 **Esta semana** (this week) | High severity (CVSS 7–8.9), or severity unknown |
| ⚪ **Monitorizar** (monitor) | Medium or low severity |

4. Writes a self-contained HTML report in Portuguese (and optionally JSON for automation), with the fixed version to upgrade to.

Kit Seguro does **not** reimplement vulnerability matching. It builds on OSV-Scanner and OSV.dev, and focuses on what small organizations are missing: prioritization, language and clarity.

## Install and run

Requirements: Python 3.9+ and OSV-Scanner v2.

1. Install OSV-Scanner from its [official releases](https://github.com/google/osv-scanner/releases). Verify the checksum of the file you download and pin a specific version.
2. Install Kit Seguro:

```bash
git clone https://github.com/<user>/kit-seguro.git
cd kit-seguro
pip install .
```

3. Scan:

```bash
kit-seguro scan ./my-project --org "My organization"      # project folder
kit-seguro scan --image nginx:1.25                         # container image
kit-seguro scan --from-json osv-output.json                # existing OSV-Scanner JSON
kit-seguro scan ./my-project --offline --kev-file kev.json # no network
kit-seguro scan ./my-project --fail-on hoje                # exit code 3 in CI if "act today" items exist
```

No external Python dependencies: the tool uses only the standard library, so it is easy to audit.

Run the tests:

```bash
python -m unittest discover -s tests -v
```

## Privacy and trust

- **Source code never leaves the machine.** In online mode only package names and versions are sent to OSV.dev. `--offline` uses local databases only.
- The report escapes all third-party advisory text, so it cannot inject content.
- The scanner is called without a shell, with arguments passed as a list.
- A security tool installed in many organizations is itself a target (see the March 2026 Trivy supply-chain compromise). Releases of Kit Seguro will be signed, and dependencies and CI actions pinned by hash, not by tag. See [SECURITY.md](SECURITY.md).

## What it does not do

No penetration testing, no scanning of networks or systems you do not own, no real-time attack detection. It does not replace a security audit.

## Roadmap

| Phase | Goal |
|---|---|
| **Now (prototype)** | CLI scanner, prioritization with exploited-vulnerability data, Portuguese HTML report |
| **Q1** | Linux host collector (installed packages, OpenSSH and kernel versions, SSH configuration, exposed ports); daily re-evaluation of the stored inventory, so new vulnerabilities trigger alerts without rescanning; e-mail alerts; pilots with 2–3 small institutions |
| **Q2** | Multi-organization core (PostgreSQL, Keycloak) with a **shared-operator mode**, where one trusted operator serves many small institutions; one-page monthly report for directors; hygiene checklists (2FA, tested backups, SSH) |
| **Q3** | Declared inventory for network and VPN appliances; signed releases, reproducible builds, external review; open training materials with Academia SINTAXY |
| **Q4** | v1.0, public results report, governance with users, expansion to a second Portuguese-speaking country |

Planned enrichments: EPSS exploit-probability scores, the EU (ENISA) exploited-vulnerability catalogue, CycloneDX SBOM export for organizations that grow into tools such as Dependency-Track.

## License

Apache-2.0.

---

## Em português

**Uma base de segurança aberta para organizações sem equipa de segurança.** O Kit Seguro diz a pequenas instituições, em português, que software usam, o que está a ser explorado hoje e o que corrigir primeiro.

**Estado:** protótipo inicial (dezembro de 2026).

### Como usar

```bash
pip install .
kit-seguro scan ./meu-projeto --org "Nome da organização"
```

O comando gera `relatorio-seguranca.html`, com três níveis de prioridade:

- 🔴 **Agir hoje:** vulnerabilidade já explorada por atacantes, ou crítica.
- 🟠 **Esta semana:** gravidade alta, ou desconhecida.
- ⚪ **Monitorizar:** gravidade média ou baixa.

Para cada item, o relatório indica a versão corrigida para a qual atualizar.

### Privacidade

O código-fonte nunca sai da máquina. Em modo online, só são enviados nomes e versões de componentes para o OSV.dev. Com `--offline`, nada sai da máquina.

### O que não faz

Não faz testes de intrusão, não analisa redes ou sistemas de terceiros, não deteta ataques em tempo real e não substitui uma auditoria.

### Contribuir

Problemas, sugestões e traduções são bem-vindos através das *issues*. Vulnerabilidades no próprio Kit Seguro devem ser comunicadas em privado: ver [SECURITY.md](SECURITY.md).
