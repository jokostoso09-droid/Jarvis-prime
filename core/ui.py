"""Rich terminal HUD and health displays."""
from __future__ import annotations
import socket
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.layout import Layout
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.syntax import Syntax
from rich.prompt import Prompt
from rich import box
try: import psutil
except ImportError: psutil=None
console=Console()
def header():
    title="[bold cyan]J.A.R.V.I.S.[/bold cyan] [bold white]P R I M E[/bold white]"
    stats=f"CPU/RAM: {psutil.cpu_percent(interval=0.1):.0f}% / {psutil.virtual_memory().percent:.0f}%" if psutil else "CPU/RAM: psutil missing"
    try: socket.create_connection(("1.1.1.1",53),timeout=1).close(); net="[green]ONLINE[/green]"
    except OSError: net="[red]OFFLINE[/red]"
    layout=Layout()
    layout.split_column(Layout(Panel(title,border_style="cyan",box=box.DOUBLE),size=5),
      Layout(Panel(f"[cyan]SEC-OPS TERMINAL[/cyan]  [green]● CORE READY[/green]\n{stats}  NETWORK: {net}",border_style="cyan"),size=4))
    console.print(layout)
def show_command(command):
    console.print(Panel(Syntax(command,"bash",theme="ansi_dark",line_numbers=False),title="COMMAND PREVIEW",border_style="cyan"))
def tool_matrix(status):
    table=Table(title="TOOL HEALTH MATRIX",box=box.ROUNDED,header_style="bold cyan")
    for name in ("TOOL","CATEGORY","STATUS","PATH"): table.add_column(name)
    total=len(status["binaries"])+len(status["python"])
    with Progress(SpinnerColumn(),TextColumn("[progress.description]{task.description}"),console=console) as progress:
        task=progress.add_task("Rendering tool health matrix",total=total)
        for name,item in status["binaries"].items():
            ready=item["status"]=="READY"
            table.add_row(name,item["category"],"[green][READY][/green]" if ready else "[red][MISSING][/red]",item["path"] or "-")
            progress.advance(task)
        for package,item in status["python"].items():
            ready=item["status"]=="READY"
            table.add_row(package,"Python","[green][READY][/green]" if ready else "[red][MISSING][/red]","-")
            progress.advance(task)
    console.print(table)
def menu():
    table=Table(box=box.SIMPLE,show_header=False,padding=(0,2))
    for key,label in [("1","Network diagnostics"),("2","Web security posture"),("3","OSINT & metadata"),
      ("4","Threat intelligence"),("5","Digital forensics"),("6","Tool health / installer"),
      ("7","Export session history"),("0","Exit")]:
        table.add_row(f"[bold cyan][{key}][/bold cyan]",label)
    console.print(Panel(table,title="[bold cyan]MISSION CONTROL[/bold cyan]",border_style="cyan"))
    return Prompt.ask("JARVIS@SEC-OPS",choices=["0","1","2","3","4","5","6","7"])
