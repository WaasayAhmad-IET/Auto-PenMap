import subprocess

def run_command(cmd, timeout=120):
    """
    Run a shell command and return its output as a string.
    cmd     : list of strings e.g. ["nmap", "-sV", target]
    timeout : seconds before giving up (default 2 min)
    """
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,   # merge stderr into stdout
            timeout=timeout,
            text=True
        )
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        return f"[!] Command timed out after {timeout}s: {' '.join(cmd)}"
    except FileNotFoundError:
        return f"[!] Tool not found. Make sure '{cmd[0]}' is installed on Kali."
    except Exception as e:
        return f"[!] Error running {' '.join(cmd)}: {str(e)}"
