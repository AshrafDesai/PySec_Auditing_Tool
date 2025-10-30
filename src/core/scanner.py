import os
import requests
from rich.console import Console

console = Console()

def scan_url(target_url):
    console.print(f"[bold cyan]Scanning:[/bold cyan] {target_url}")
    try:
        response = requests.get(target_url, timeout=5)
        console.print(f"[green]Status Code:[/green] {response.status_code}")
        if "X-Frame-Options" not in response.headers:
            console.print(f"[yellow]Warning:[/yellow] Missing X-Frame-Options header.")
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
