import pandas as pd

def save_report(data, filename="security_report.csv"):
    df = pd.DataFrame(data)
    df.to_csv(filename, index=False)
    print(f"[+] Report saved as {filename}")
