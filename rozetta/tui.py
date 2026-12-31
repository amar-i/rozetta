"""Rich-based terminal output and Textual TUI dashboard."""

from __future__ import annotations

import time

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

console = Console()


class RichOutput:
    """Rich-formatted output for the CLI solve command."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.step_count = 0
        self.start_time = time.time()
        self.tool_calls: list[dict] = []

    def header(self, binary: str, goal: str, provider_name: str) -> None:
        from pathlib import Path
        binary_name = Path(binary).name
        display_goal = _compact_goal(goal)

        console.print()
        console.print(Panel.fit(
            f"[bold cyan]ROZETTA v1.0.0[/bold cyan]  │  "
            f"[dim]Provider: {provider_name}[/dim]\n"
            f"Binary: [bold]{escape(binary_name)}[/bold]  │  "
            f"Goal: [italic]{escape(display_goal)}[/italic]",
            border_style="cyan",
            padding=(0, 1),
        ))
        console.print()

    def on_step(self, event: dict) -> None:
        etype = event.get("type", "")

        if etype == "start":
            pass

        elif etype == "thinking":
            step = event.get("step", 0)
            content = event.get("content", "")
            console.print(f"\n[bold blue]\\[STEP {step}][/bold blue] " + "─" * 55)
            if content:
                # Show first few lines of thinking
                lines = content.strip().splitlines()
                preview = "\n  ".join(lines[:8])
                console.print(f"  [dim italic]{escape(preview)}[/dim italic]")

        elif etype == "tool_call":
            tool = event.get("tool", "?")
            args = event.get("arguments", {})
            output = event.get("output", "")
            elapsed = event.get("elapsed", 0)

            arg_str = _format_args(args)
            console.print(f"  [bold green]►[/bold green] [cyan]{tool}[/cyan]  [dim]{escape(arg_str)}[/dim]  [dim]({elapsed:.1f}s)[/dim]")

            if output and self.verbose:
                output_preview = output[:800].strip()
                if output_preview:
                    console.print(Panel(
                        escape(output_preview) + ("\n[dim]...[/dim]" if len(output) > 800 else ""),
                        border_style="dim",
                        padding=(0, 1),
                    ))
            elif output:
                # Show first few lines
                lines = output.strip().splitlines()
                preview = "\n    ".join(lines[:5])
                console.print(f"    [dim]{escape(preview)}[/dim]")
                if len(lines) > 5:
                    console.print(f"    [dim]... [{len(lines) - 5} more lines][/dim]")

            self.tool_calls.append(event)

        elif etype == "solved":
            solution = event.get("solution", "")
            explanation = event.get("explanation", "")
            step = event.get("step", 0)
            console.print()
            console.print(Panel(
                f"[bold yellow]★  SOLVED[/bold yellow]\n\n"
                f"[bold white]{escape(solution)}[/bold white]\n\n"
                f"[dim]{escape(explanation[:500])}[/dim]",
                border_style="yellow",
                padding=(1, 2),
            ))

        elif etype == "stopped":
            reason = event.get("reason", "")
            last = event.get("last_thought", "")
            console.print(f"\n[yellow]Agent stopped: {reason}[/yellow]")
            if last:
                console.print(f"[dim]Last thought: {escape(last[:200])}[/dim]")

        elif etype == "error":
            console.print(f"\n[red]Error: {escape(event.get('error', ''))}[/red]")

        elif etype == "logged":
            console.print(f"[dim]Attempt logged: {event.get('path')}[/dim]")

    def summary(self, result: dict) -> None:
        solved = result.get("solved", False)
        solution = result.get("solution", "")
        steps = result.get("steps", 0)
        duration = result.get("duration", 0)
        tool_log = result.get("tool_log", [])
        tools_used = list({t["tool"] for t in tool_log})

        console.print()
        if solved:
            console.print(Panel(
                f"[bold green]★ {escape(solution)}[/bold green]\n\n"
                f"Solved in [bold]{steps}[/bold] steps  │  "
                f"[bold]{len(tool_log)}[/bold] tool calls  │  "
                f"[bold]{duration:.1f}s[/bold]\n"
                f"Tools: [dim]{', '.join(sorted(tools_used))}[/dim]",
                border_style="green",
                title="[bold green]SOLVED[/bold green]",
                padding=(1, 2),
            ))
        else:
            detail = result.get("solution") or result.get("error") or ""
            detail_block = f"\n\n[white]{escape(str(detail)[:1000])}[/white]" if detail else ""
            console.print(Panel(
                f"[bold red]✗ Not solved[/bold red]{detail_block}\n\n"
                f"{steps} steps  │  {len(tool_log)} tool calls  │  {duration:.1f}s\n"
                f"Tools tried: [dim]{', '.join(sorted(tools_used))}[/dim]",
                border_style="red",
                title="[bold red]UNSOLVED[/bold red]",
                padding=(1, 2),
            ))


def _format_args(args: dict) -> str:
    if not args:
        return ""
    parts = []
    for k, v in args.items():
        if k == "code":
            parts.append("code=<script>")
        elif isinstance(v, str) and len(v) > 40:
            parts.append(f"{k}={v[:40]!r}...")
        else:
            parts.append(f"{k}={v!r}")
    return ", ".join(parts[:3])


def _compact_goal(goal: str, max_len: int = 180) -> str:
    one_line = " ".join(str(goal).split())
    if len(one_line) <= max_len:
        return one_line
    return one_line[: max_len - 3].rstrip() + "..."


def run_tui(binary: str, goal: str, provider, config) -> None:
    """Launch Textual TUI dashboard."""
    try:
        import asyncio

        from textual.app import App, ComposeResult
        from textual.widgets import Footer, Header, Log, Static

        class RozettaApp(App):
            CSS = """
            Screen {
                layout: grid;
                grid-size: 2;
                grid-rows: 3fr 1fr;
            }
            #thinking-panel {
                border: solid cyan;
                padding: 1;
            }
            #tools-panel {
                border: solid green;
                padding: 1;
            }
            #status-bar {
                column-span: 2;
                border: solid yellow;
                padding: 0 1;
                height: 3;
            }
            """

            def compose(self) -> ComposeResult:
                yield Header()
                yield Log(id="thinking-panel", auto_scroll=True, max_lines=500)
                yield Log(id="tools-panel", auto_scroll=True, max_lines=500)
                yield Static(id="status-bar")
                yield Footer()

            def on_mount(self) -> None:
                self.title = "ROZETTA"
                self.sub_title = f"{binary} - {goal}"
                self.run_worker(self._run_agent())

            async def _run_agent(self) -> None:
                from rozetta.core.agent import RozettaAgent
                agent = RozettaAgent(provider, config)

                thinking_log = self.query_one("#thinking-panel", Log)
                tools_log = self.query_one("#tools-panel", Log)
                status = self.query_one("#status-bar", Static)

                def on_step(event):
                    etype = event.get("type", "")
                    if etype == "thinking":
                        thinking_log.write_line(f"[STEP {event['step']}] {event['content'][:200]}")
                    elif etype == "tool_call":
                        tools_log.write_line(f"  ► {event['tool']} {_format_args(event.get('arguments', {}))}")
                        tools_log.write_line(f"    {event.get('output', '')[:200]}")
                    elif etype == "solved":
                        status.update(f"★ SOLVED: {event['solution']}")
                    elif etype == "stopped":
                        status.update(f"Stopped: {event.get('reason')}")

                await asyncio.get_event_loop().run_in_executor(
                    None, lambda: agent.solve(binary, goal, on_step=on_step)
                )

        app = RozettaApp()
        app.run()

    except ImportError:
        console.print("[yellow]Textual not available, falling back to Rich output[/yellow]")
        output = RichOutput(verbose=config.verbose)
        output.header(binary, goal, provider.name)
        from rozetta.core.agent import RozettaAgent
        agent = RozettaAgent(provider, config)
        result = agent.solve(binary, goal, on_step=output.on_step)
        output.summary(result)
