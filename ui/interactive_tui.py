#!/usr/bin/env python3
"""
MalwareForge Interactive TUI
Rich-based terminal user interface for MalwareForge operations.
"""

import os
import sys
import argparse
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.prompt import Prompt, Confirm, IntPrompt
from rich.box import Box
import json

from core.signature_engine import SignatureEngine, ThreatLevel
from ai.lstm_detector import LSTMMalwareDetector
from scanner.recursive_scanner import RecursiveScanner
from isolation.quarantine import QuarantineVault
from mitigation.remediation import RemediationEngine


console = Console()


class MalwareForgeTUI:
    """Interactive TUI for MalwareForge."""

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.console = console
        self._init_components()

    def _init_components(self):
        with self.console.status("[bold cyan]Initializing MalwareForge...") as status:
            self.signature_engine = SignatureEngine(db_path="signature_db/")
            self.ai_detector = LSTMMalwareDetector(model_path="ai_model/malware_lstm.pt")
            self.quarantine = QuarantineVault(vault_path="quarantine_vault/", encryption_enabled=True)
            self.remediation = RemediationEngine(dry_run=self.dry_run)
            self.scanner = RecursiveScanner(max_workers=8)
        self.console.print("[bold green][+] MalwareForge ready!\n")

    def analyze_file(self, file_path: str) -> dict:
        result = {
            'file': file_path,
            'signature_analysis': None,
            'ai_analysis': None,
            'combined_score': 0.0,
            'verdict': 'UNKNOWN',
            'threat_level': 'CLEAN'
        }

        sig_result = self.signature_engine.full_signature_analysis(file_path)
        result['signature_analysis'] = sig_result

        sig_score = sig_result.get('severity_score', 0) / 10.0
        if sig_result.get('hash_match'):
            sig_score = 1.0
        elif sig_result.get('yara_matches'):
            sig_score = max(sig_score, 0.7)

        result['signature_score'] = sig_score

        try:
            ai_prob, ai_class, ai_conf = self.ai_detector.predict(file_path)
            result['ai_analysis'] = {'probability': ai_prob, 'classification': ai_class, 'confidence': ai_conf}
            result['ai_score'] = ai_prob
        except Exception as e:
            result['ai_analysis'] = {'error': str(e)}
            result['ai_score'] = 0.0

        if result['ai_score'] > 0:
            result['combined_score'] = (sig_score * 0.6) + (result['ai_score'] * 0.4)
        else:
            result['combined_score'] = sig_score

        if result['combined_score'] >= 0.8:
            result['verdict'] = 'MALICIOUS'
        elif result['combined_score'] >= 0.5:
            result['verdict'] = 'SUSPICIOUS'
        else:
            result['verdict'] = 'CLEAN'

        result['threat_level'] = sig_result.get('threat_level', ThreatLevel.CLEAN).value
        result['details'] = sig_result.get('details', [])
        return result

    def render_result(self, result: dict):
        file_path = result['file']
        score = result['combined_score']
        verdict = result['verdict']

        verdict_styles = {
            'MALICIOUS': '[bold red]MALICIOUS[/bold red]',
            'SUSPICIOUS': '[bold yellow]SUSPICIOUS[/bold yellow]',
            'CLEAN': '[bold green]CLEAN[/bold green]',
            'UNKNOWN': '[bold white]UNKNOWN[/bold white]'
        }

        style = verdict_styles.get(verdict, '[bold white]UNKNOWN[/bold white]')

        self.console.print(Panel(
            f"{style}  |  Score: [cyan]{score:.2f}[/cyan]  |  Threat: [yellow]{result.get('threat_level', 'N/A')}[/yellow]",
            title=f"[bold]Analysis: {file_path}[/bold]",
            box=Box.DOUBLE,
            expand=False
        ))

        sig = result.get('signature_analysis', {})
        if sig.get('yara_matches'):
            self.console.print("\n[bold red]YARA Matches:[/bold red]")
            for match in sig['yara_matches']:
                self.console.print(f"  • [red]{match}[/red]")

        if sig.get('details'):
            self.console.print("\n[bold]Details:[/bold]")
            for d in sig['details'][:5]:
                self.console.print(f"  • {d}")

        ai = result.get('ai_analysis')
        if ai and 'error' not in ai:
            self.console.print(f"\n[bold]AI:[/bold] {ai.get('classification')} (conf: {ai.get('confidence', 0):.2f})")
        self.console.print()

    def cmd_analyze(self, file_path: str = None):
        if not file_path:
            file_path = Prompt.ask("[cyan]Enter file path to analyze[/cyan]")

        if not os.path.exists(file_path):
            self.console.print(f"[bold red]File not found:[/bold red] {file_path}")
            return

        self.console.print(f"\n[*] Analyzing: {file_path}\n")
        result = self.analyze_file(file_path)
        self.render_result(result)

        if result['verdict'] in ['MALICIOUS', 'SUSPICIOUS']:
            if Confirm.ask("[yellow]Quarantine this file?[/yellow]", default=False):
                entry = self.quarantine.quarantine_file(file_path, malware_type=result['verdict'], ai_score=result['combined_score'])
                if entry:
                    self.console.print(f"[bold green]+ File quarantined:[/bold green] {entry.entry_id}")
                else:
                    self.console.print("[bold red]+ Quarantine failed[/bold red]")

    def cmd_scan(self, directory: str = None):
        if not directory:
            directory = Prompt.ask("[cyan]Enter directory path to scan[/cyan]")

        if not os.path.isdir(directory):
            self.console.print(f"[bold red]Not a directory:[/bold red] {directory}")
            return

        use_ai = Confirm.ask("[cyan]Enable AI verification?[/cyan]", default=True)
        auto_quar = Confirm.ask("[cyan]Auto-quarantine malicious files?[/cyan]", default=True)

        self.console.print(f"\n[*] Scanning: {directory}")
        self.console.print(f"[*] AI: {'enabled' if use_ai else 'disabled'} | Auto-quarantine: {'enabled' if auto_quar else 'disabled'}\n")

        results = []
        malicious_files = []
        suspicious_files = []

        def analyze_callback(file_path: str, snapshot_path: str, sha256: str):
            result = self.analyze_file(snapshot_path)
            result['file'] = file_path
            result['sha256'] = sha256
            results.append(result)
            if result['verdict'] == 'MALICIOUS':
                malicious_files.append((file_path, result))
            elif result['verdict'] == 'SUSPICIOUS':
                suspicious_files.append((file_path, result))
            return {
                'signatures': result.get('signature_analysis', {}).get('yara_matches', []),
                'ai_score': result.get('ai_score', 0.0),
                'ai_classification': result.get('ai_analysis', {}).get('classification', 'unknown'),
                'status': result['verdict'].lower()
            }

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn(), TextColumn("[cyan]{task.completed}[/cyan]"), TimeElapsedColumn(), console=self.console) as progress:
            task = progress.add_task("[cyan]Scanning...", total=None)
            self.scanner.scan_directory(directory, scan_snapshot_callback=analyze_callback)
            progress.update(task, completed=len(results))

        table = Table(title="[bold]Scan Results[/bold]", box=Box.DOUBLE)
        table.add_column("Verdict", style="bold")
        table.add_column("Count", justify="right")

        table.add_row("[red]MALICIOUS[/red]", str(len(malicious_files)))
        table.add_row("[yellow]SUSPICIOUS[/yellow]", str(len(suspicious_files)))
        table.add_row("[green]CLEAN[/green]", str(len(results) - len(malicious_files) - len(suspicious_files)))

        self.console.print(table)

        if malicious_files and auto_quar and not self.dry_run:
            self.console.print(f"\n[*] Quarantining {len(malicious_files)} malicious files...")
            for fp, res in malicious_files:
                entry = self.quarantine.quarantine_file(fp, malware_type='SCAN_DETECTED', ai_score=res['combined_score'], expected_sha256=res['sha256'])
                if entry:
                    self.console.print(f"  [green]+[/green] {fp} -> {entry.entry_id}")

        if malicious_files:
            self.console.print("\n[bold red]Malicious files:[/bold red]")
            for fp, res in malicious_files:
                self.console.print(f"  • {fp} [dim](score: {res['combined_score']:.2f})[/dim]")

        if suspicious_files:
            self.console.print("\n[bold yellow]Suspicious files:[/bold yellow]")
            for fp, res in suspicious_files:
                self.console.print(f"  • {fp} [dim](score: {res['combined_score']:.2f})[/dim]")

    def cmd_list_quarantine(self):
        entries = self.quarantine.list_quarantined()
        if not entries:
            self.console.print("[yellow]No quarantined files.[/yellow]")
            return

        table = Table(title="[bold]Quarantined Files[/bold]", box=Box.DOUBLE)
        table.add_column("Entry ID", style="cyan")
        table.add_column("Original Path", style="white")
        table.add_column("Type", style="yellow")
        table.add_column("Quarantined At", style="dim")

        for entry in entries:
            table.add_row(
                entry.get('entry_id', 'N/A'),
                (entry.get('original_path', 'N/A') or 'N/A')[:50],
                entry.get('malware_type', 'UNKNOWN'),
                (entry.get('quarantined_at', 'N/A') or 'N/A')[:19]
            )
        self.console.print(table)

    def cmd_restore(self, entry_id: str = None):
        if not entry_id:
            entry_id = Prompt.ask("[cyan]Enter Entry ID to restore[/cyan]")
        target = Prompt.ask("[cyan]Target path (Enter for original)[/cyan]", default="")
        success = self.quarantine.restore_file(entry_id, target if target else None)
        if success:
            self.console.print(f"[bold green]+ File restored:[/bold green] {entry_id}")
        else:
            self.console.print(f"[bold red]+ Restore failed[/bold red]")

    def cmd_remediate(self):
        self.console.print("[bold]Remediation Actions[/bold]\n")
        self.console.print("1. Kill process by PID")
        self.console.print("2. Block IP address")
        self.console.print("3. Block domain")
        self.console.print("4. Block malware hash")

        choice = IntPrompt.ask("[cyan]Select action[/cyan]", choices=["1", "2", "3", "4"])
        threat_data = {}

        if choice == 1:
            pids = Prompt.ask("[cyan]PIDs (comma-separated)[/cyan]")
            threat_data['pids'] = [int(p.strip()) for p in pids.split(',')]
        elif choice == 2:
            ips = Prompt.ask("[cyan]IP addresses (comma-separated)[/cyan]")
            threat_data['ips'] = [i.strip() for i in ips.split(',')]
        elif choice == 3:
            domains = Prompt.ask("[cyan]Domains (comma-separated)[/cyan]")
            threat_data['domains'] = [d.strip() for d in domains.split(',')]
        elif choice == 4:
            hashes = Prompt.ask("[cyan]Hashes (comma-separated)[/cyan]")
            threat_data['hashes'] = [h.strip() for h in hashes.split(',')]

        results = self.remediation.remediate(threat_data)
        for r in results:
            status = "[green]+[/green]" if r['success'] else "[red]✗[/red]"
            self.console.print(f"{status} {r['action']}: {r['message']}")

    def cmd_dashboard(self):
        panel = Panel(
            f"[bold cyan]MalwareForge Dashboard[/bold cyan]\n\n"
            f"Quarantine Vault: [cyan]{self.quarantine.vault_path}[/cyan]\n"
            f"Encrypted: [yellow]{self.quarantine.encryption_enabled}[/yellow]\n"
            f"Dry Run Mode: [yellow]{self.dry_run}[/yellow]",
            box=Box.DOUBLE
        )
        self.console.print(panel)

    def cmd_help(self):
        table = Table(title="[bold]MalwareForge Commands[/bold]", box=Box.DOUBLE)
        table.add_column("Command", style="cyan")
        table.add_column("Description", style="white")

        for cmd, desc in [
            ("analyze <path>", "Analyze a single file"),
            ("scan <path>", "Scan a directory recursively"),
            ("list-quarantine", "Show quarantined files"),
            ("restore <id>", "Restore a quarantined file"),
            ("remediate", "Interactive remediation menu"),
            ("dashboard", "Quick status overview"),
            ("help", "Show this help"),
            ("clear", "Clear screen"),
            ("quit / exit", "Exit TUI"),
        ]:
            table.add_row(cmd, desc)
        self.console.print(table)

    def run_interactive(self):
        self.cmd_help()
        self.console.print()

        while True:
            try:
                cmd = Prompt.ask("[bold cyan]MalwareForge[/bold cyan]").strip()
                if not cmd:
                    continue

                parts = cmd.split()
                action = parts[0].lower()
                arg = parts[1] if len(parts) > 1 else None

                if action in ('quit', 'exit', 'q'):
                    self.console.print("[bold green]Goodbye![/bold green]")
                    break
                elif action == 'clear':
                    self.console.clear()
                elif action == 'analyze':
                    self.cmd_analyze(arg)
                elif action == 'scan':
                    self.cmd_scan(arg)
                elif action == 'list-quarantine':
                    self.cmd_list_quarantine()
                elif action == 'restore':
                    self.cmd_restore(arg)
                elif action == 'remediate':
                    self.cmd_remediate()
                elif action == 'dashboard':
                    self.cmd_dashboard()
                elif action in ('help', '?'):
                    self.cmd_help()
                else:
                    self.console.print(f"[red]Unknown:[/red] {action}. Type 'help'.")

            except KeyboardInterrupt:
                self.console.print("\n[yellow]Ctrl+C - Type 'quit' to exit.[/yellow]")
            except Exception as e:
                self.console.print(f"[bold red]Error:[/bold red] {e}")


def main():
    parser = argparse.ArgumentParser(description='MalwareForge Interactive TUI')
    parser.add_argument('--dry-run', action='store_true', help='Dry run mode')
    parser.add_argument('command', nargs='?', help='Command')
    parser.add_argument('path', nargs='?', help='Path argument')
    args = parser.parse_args()

    tui = MalwareForgeTUI(dry_run=args.dry_run)

    if args.command:
        if args.command == 'analyze':
            tui.cmd_analyze(args.path)
        elif args.command == 'scan':
            tui.cmd_scan(args.path)
        elif args.command == 'list-quarantine':
            tui.cmd_list_quarantine()
        elif args.command == 'restore':
            tui.cmd_restore(args.path)
        elif args.command == 'remediate':
            tui.cmd_remediate()
        elif args.command == 'dashboard':
            tui.cmd_dashboard()
        elif args.command == 'help':
            tui.cmd_help()
        else:
            parser.print_help()
    else:
        tui.run_interactive()


if __name__ == '__main__':
    main()
