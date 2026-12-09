"""Command-line interface: soclab validate | hunt | coverage."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, coverage, sigma, wazuh
from .hunt import hunt, render_markdown, render_table
from .logs import LogError, read_events

ROOT = Path.cwd()
DEFAULT_SIGMA = Path("detections/sigma")
DEFAULT_WAZUH = Path("detections/wazuh/local_rules.xml")
DEFAULT_SIMS = Path("simulations/simulations.yml")
MATRIX = Path("simulations/ATTACK-MATRIX.md")
LAYER = Path("simulations/navigator-layer.json")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soclab", description="Detection-as-code tooling for the home SOC lab.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--sigma", type=Path, default=DEFAULT_SIGMA, help="Sigma rules folder")
    parser.add_argument("--wazuh", type=Path, default=DEFAULT_WAZUH, help="Wazuh local_rules.xml")
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="lint Sigma rules, Wazuh rules and simulations.yml")
    v.add_argument("--simulations", type=Path, default=DEFAULT_SIMS)

    h = sub.add_parser("hunt", help="run all rules over JSONL event logs and print a timeline")
    h.add_argument("logs", nargs="+", type=Path, help="JSON Lines files, one event per line")
    h.add_argument("-f", "--format", choices=("table", "json", "md"), default="table")
    h.add_argument("--engine", choices=("all", "sigma", "wazuh"), default="all")

    c = sub.add_parser("coverage", help="build the ATT&CK matrix and Navigator layer")
    c.add_argument("--simulations", type=Path, default=DEFAULT_SIMS)
    mode = c.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help=f"write {MATRIX} and {LAYER}")
    mode.add_argument("--check", action="store_true", help="exit 1 if the committed files are out of date")
    return parser


def _load(args) -> tuple[list[sigma.SigmaRule], list[wazuh.WazuhRule]]:
    return sigma.load_rules(args.sigma), wazuh.load_rules(args.wazuh)


def cmd_validate(args) -> int:
    sigma_rules, wazuh_rules = _load(args)
    problems = [p for r in sigma_rules for p in sigma.validate_rule(r)]
    ids = [r.rule_id for r in sigma_rules]
    problems += [f"duplicate Sigma id {i}" for i in sorted({i for i in ids if ids.count(i) > 1})]
    problems += wazuh.validate_rules(wazuh_rules)
    sims = coverage.load_simulations(args.simulations)
    problems += coverage.validate_simulations(sims, ROOT, sigma_rules, wazuh_rules)
    for problem in problems:
        print(f"FAIL  {problem}")
    print(
        f"{len(sigma_rules)} Sigma rules, {len(wazuh_rules)} Wazuh rules, "
        f"{len(sims['simulations'])} simulations: {'OK' if not problems else f'{len(problems)} problem(s)'}"
    )
    return 1 if problems else 0


def cmd_hunt(args) -> int:
    sigma_rules, wazuh_rules = _load(args)
    if args.engine == "wazuh":
        sigma_rules = []
    if args.engine == "sigma":
        wazuh_rules = []
    events = []
    for path in args.logs:
        events.extend(read_events(path))
    hits = hunt(events, sigma_rules, wazuh_rules)
    if args.format == "json":
        print(json.dumps([h.to_dict() for h in hits], indent=2))
    elif args.format == "md":
        print(render_markdown(hits), end="")
    else:
        print(render_table(hits))
    return 0


def cmd_coverage(args) -> int:
    sigma_rules, wazuh_rules = _load(args)
    sims = coverage.load_simulations(args.simulations)
    results = coverage.detection_results(sims, ROOT, sigma_rules, wazuh_rules)
    matrix = coverage.render_matrix(sims, results)
    layer = coverage.render_layer(coverage.navigator_layer(sims, results))
    if args.write:
        MATRIX.write_text(matrix, encoding="utf-8")
        LAYER.write_text(layer, encoding="utf-8")
        print(f"wrote {MATRIX} and {LAYER}")
    elif args.check:
        stale = [p for p, text in ((MATRIX, matrix), (LAYER, layer))
                 if not p.is_file() or p.read_text(encoding="utf-8") != text]
        for path in stale:
            print(f"STALE {path}: run `soclab coverage --write`")
        if stale:
            return 1
        print("coverage files are up to date")
    else:
        print(matrix)
    failing = [sid for sid, outcome in results.items() if not all(outcome.values())]
    if failing:
        print(f"rules did not fire on the sample for: {', '.join(failing)}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return {"validate": cmd_validate, "hunt": cmd_hunt, "coverage": cmd_coverage}[args.command](args)
    except (OSError, LogError, sigma.SigmaError, wazuh.WazuhRuleError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
