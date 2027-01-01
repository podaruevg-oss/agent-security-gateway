"""python -m harness {preflight,run,status}."""

import argparse
import json
from pathlib import Path
import sys

from .config import load_config
from .orchestrator import Orchestrator
from .repository_run import RepositoryRun, ResumeError
from .fixture_run import FixtureRun
from .snapshot import verify_repository
from adapters.codex_cli import CodexCLI
from adapters.claude_cli import ClaudeCLI


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m harness")
    commands = parser.add_subparsers(dest="command", required=True)
    preflight = commands.add_parser("preflight")
    preflight.add_argument("--config", default="config.example.json")
    codex_preflight = commands.add_parser("codex-preflight")
    codex_preflight.add_argument("--config", required=True)
    claude_preflight = commands.add_parser("claude-audit-preflight")
    claude_preflight.add_argument("--model", default="haiku")
    schema_preflight = commands.add_parser("claude-audit-schema-preflight")
    schema_preflight.add_argument("--model", default="haiku")
    model_policy = schema_preflight.add_mutually_exclusive_group(required=True)
    model_policy.add_argument("--expected-model")
    model_policy.add_argument("--allow-model-family", action="append")
    model_policy.add_argument("--allow-reported-model", action="append")
    run = commands.add_parser("run")
    run.add_argument("--config", required=True)
    commands.add_parser("mini-run")
    resume = commands.add_parser("resume")
    resume.add_argument("run_id")
    resume.add_argument("--config", required=True)
    preview = commands.add_parser("preview")
    preview.add_argument("run_id")
    preview.add_argument("--config", required=True)
    preview.add_argument("--adapter", choices=["codex", "claude"], required=True)
    preview.add_argument("--role", choices=["builder", "auditor"], default="auditor")
    status = commands.add_parser("status")
    status.add_argument("run_id")
    status.add_argument("--config")
    args = parser.parse_args(argv)
    try:
        if args.command == "preflight":
            config = load_config(args.config)
            print(json.dumps({"ready": True, "mode": config["mode"], "task_id": config["task"]["id"]}))
            return 0
        if args.command == "codex-preflight":
            config = load_config(args.config)
            if config["mode"] != "fixture_execution":
                raise ValueError("Codex bootstrap preflight requires a disposable fixture configuration")
            result = CodexCLI(mode="FIXTURE_EXECUTION", model=config["codex_model"]).preflight(
                workspace=config["repository_path"], timeout=min(30, config["builder_timeout"]))
            print(json.dumps(result))
            return 0 if result["bootstrap_ok"] and result["process_success"] else 1
        if args.command == "claude-audit-preflight":
            from .claude_preflight import run_claude_preflight
            result = run_claude_preflight(model=args.model)
            print(json.dumps(result))
            return 0 if result["classified_result"] == "SUCCESS" else 1
        if args.command == "claude-audit-schema-preflight":
            from .claude_preflight import run_claude_schema_preflight
            result = run_claude_schema_preflight(
                model=args.model, expected_model=args.expected_model,
                allowed_model_families=args.allow_model_family,
                allowed_reported_models=args.allow_reported_model)
            print(json.dumps(result))
            return 0 if result["classified_result"] == "SUCCESS" else 1
        if args.command == "run":
            config = load_config(args.config)
            orchestrator = (Orchestrator(config) if config["mode"] == "mock" else
                            FixtureRun(config) if config["mode"] == "fixture_execution" else RepositoryRun(config))
            state = orchestrator.execute() if config["mode"] == "mock" else orchestrator.start()
            print(json.dumps({"run_id": orchestrator.run_id, "state": state.value, "run_dir": str(orchestrator.run_dir)}))
            return 0 if state.value == "SAFE" else 1
        if args.command == "mini-run":
            from .mini_gate import MiniInventoryAuditor, bootstrap_mini
            config, target = bootstrap_mini()
            runner = FixtureRun(config, auditor=MiniInventoryAuditor())
            state = runner.start()
            print(json.dumps({"run_id": runner.run_id, "state": state.value,
                              "run_dir": str(runner.run_dir), "fixture": str(target)}))
            return 0 if state.value == "SAFE" else 1
        if not args.run_id.isalnum():
            raise ValueError("invalid run ID")
        if args.command == "resume":
            config = load_config(args.config)
            if config["mode"] != "repository_dry_run":
                raise ValueError("resume currently supports repository_dry_run only")
            runner = RepositoryRun(config, run_id=args.run_id)
            state = runner.resume()
            print(json.dumps({"run_id": runner.run_id, "state": state.value, "run_dir": str(runner.run_dir)}))
            return 0 if state.value == "SAFE" else 1
        if args.command == "preview":
            config = load_config(args.config)
            if config["mode"] != "repository_dry_run":
                raise ValueError("preview requires repository_dry_run")
            runner = RepositoryRun(config, run_id=args.run_id)
            runner._validate_resume()
            directory = runner.run_dir / "iteration-001"
            snapshot = json.loads((directory / "snapshot.json").read_text(encoding="utf-8"))
            verify_repository(snapshot)
            adapter = CodexCLI(mode="COMMAND_PREVIEW") if args.adapter == "codex" else ClaudeCLI(mode="COMMAND_PREVIEW")
            result = adapter.preview(role=args.role, snapshot_path=snapshot["snapshot_path"],
                                     prompt_path=Path(__file__).resolve().parents[1] / "prompts" / f"{args.role}.md",
                                     output_path=directory / f"{args.role}.{args.adapter}.preview.json")
            print(json.dumps(result))
            return 0
        base = Path(load_config(args.config)["runs_dir"]) if args.config else Path(__file__).resolve().parents[1] / "runs"
        path = base / args.run_id / "run.json"
        print(path.read_text(encoding="utf-8"))
        return 0
    except (OSError, ValueError, ResumeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
