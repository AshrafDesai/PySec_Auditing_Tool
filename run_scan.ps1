# run_scan.ps1 - activate venv and run Python scan non-interactively
$project = "D:\Ashraf_Programming\Pysec_Audit_Tool\PySec_Auditor"
$venv = "$project\..\.venv\Scripts\Activate.ps1"
# if your venv path differs, update above

# Example single-run non-interactive (pass target as arg)
param(
  [string]$target = "https://www.surfatechintegratedsolutions.com"
)

# Activate venv
if (Test-Path $venv) {
  & $venv
} else {
  Write-Host "Venv activation script not found at $venv"
}

# Run the scan (non-interactive mode)
Push-Location $project
python run.py <<< $target  # here-string to supply input
Pop-Location
