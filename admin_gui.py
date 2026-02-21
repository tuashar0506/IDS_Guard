import os
import ssl
import json
import socket
import time
import secrets
import tkinter as tk
from tkinter import messagebox, scrolledtext

HOST = "127.0.0.1"
PORT = 8443

BASE_DIR = os.path.dirname(__file__)
CA_CERT = os.path.join(BASE_DIR, "cert", "server.crt")

def tls_request(payload: dict) -> dict:
    payload["ts"] = int(time.time())
    payload["nonce"] = secrets.token_hex(16)

    ctx = ssl.create_default_context(cafile=CA_CERT)
    ctx.check_hostname = False

    with socket.create_connection((HOST, PORT)) as sock:
        with ctx.wrap_socket(sock, server_hostname=HOST) as ssock:
            ssock.sendall(json.dumps(payload).encode("utf-8"))
            data = ssock.recv(65535)
            return json.loads(data.decode("utf-8"))

class AdminGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("IDS-Guard Admin Console (CW2)")
        self.root.geometry("950x620")
        self.username = ""
        self.password = ""

        self._build_login()

    def _build_login(self):
        self.login_frame = tk.Frame(self.root)
        self.login_frame.pack(pady=20)

        tk.Label(self.login_frame, text="Admin Login", font=("Arial", 16)).grid(row=0, column=0, columnspan=2, pady=10)
        tk.Label(self.login_frame, text="Username").grid(row=1, column=0, sticky="e")
        tk.Label(self.login_frame, text="Password").grid(row=2, column=0, sticky="e")

        self.user_entry = tk.Entry(self.login_frame, width=25)
        self.pass_entry = tk.Entry(self.login_frame, width=25, show="*")
        self.user_entry.grid(row=1, column=1, padx=8, pady=5)
        self.pass_entry.grid(row=2, column=1, padx=8, pady=5)

        tk.Button(self.login_frame, text="Login", width=18, command=self.login).grid(row=3, column=0, columnspan=2, pady=10)

    def login(self):
        u = self.user_entry.get().strip()
        p = self.pass_entry.get().strip()
        resp = tls_request({"action": "admin_login", "username": u, "password": p})
        if resp.get("ok"):
            self.username, self.password = u, p
            self.login_frame.destroy()
            self._build_console()
        else:
            messagebox.showerror("Login Failed", "Invalid admin credentials.")

    def _build_console(self):
        top = tk.Frame(self.root)
        top.pack(pady=10)

        tk.Button(top, text="Refresh Logs", width=18, command=self.refresh_logs).grid(row=0, column=0, padx=5)
        tk.Button(top, text="Refresh Blocklist", width=18, command=self.refresh_blocks).grid(row=0, column=1, padx=5)
        tk.Button(top, text="Unblock Selected IP", width=18, command=self.unblock_selected).grid(row=0, column=2, padx=5)
        tk.Button(top, text="Change Password", width=18, command=self.change_password_popup).grid(row=0, column=3, padx=5)

        mid = tk.Frame(self.root)
        mid.pack(fill="both", expand=True, padx=10, pady=10)

        tk.Label(mid, text="Recent Logs").grid(row=0, column=0, sticky="w")
        tk.Label(mid, text="Blocked IPs").grid(row=0, column=1, sticky="w")

        self.log_area = scrolledtext.ScrolledText(mid, width=80, height=25)
        self.log_area.grid(row=1, column=0, padx=5, pady=5, sticky="nsew")

        self.block_list = tk.Listbox(mid, width=35, height=25)
        self.block_list.grid(row=1, column=1, padx=5, pady=5, sticky="nsew")

        mid.grid_columnconfigure(0, weight=3)
        mid.grid_columnconfigure(1, weight=1)
        mid.grid_rowconfigure(1, weight=1)

        self.refresh_logs()
        self.refresh_blocks()

    def _auth(self) -> dict:
        return {"username": self.username, "password": self.password}

    def refresh_logs(self):
        resp = tls_request({"action": "admin_get_logs", "limit": 200, **self._auth()})
        if not resp.get("ok"):
            messagebox.showerror("Error", "Failed to fetch logs.")
            return
        self.log_area.delete("1.0", tk.END)
        for ts, level, event_type, ip, user, msg in resp["logs"]:
            self.log_area.insert(tk.END, f"[{ts}] {level} {event_type} ip={ip} user={user} :: {msg}\n")
        self.log_area.see(tk.END)

    def refresh_blocks(self):
        resp = tls_request({"action": "admin_get_blocks", **self._auth()})
        if not resp.get("ok"):
            messagebox.showerror("Error", "Failed to fetch blocklist.")
            return
        self.block_list.delete(0, tk.END)
        for ip, until_ts in resp["blocks"]:
            self.block_list.insert(tk.END, f"{ip} (until {int(until_ts)})")

    def unblock_selected(self):
        sel = self.block_list.curselection()
        if not sel:
            messagebox.showwarning("Select IP", "Select an IP from the blocklist.")
            return
        item = self.block_list.get(sel[0])
        ip = item.split(" ")[0].strip()
        resp = tls_request({"action": "admin_unblock", "ip": ip, **self._auth()})
        if resp.get("ok"):
            messagebox.showinfo("Unblocked", f"{ip} unblocked successfully.")
            self.refresh_blocks()
            self.refresh_logs()
        else:
            messagebox.showerror("Error", "Failed to unblock IP.")

    def change_password_popup(self):
        win = tk.Toplevel(self.root)
        win.title("Change Password")
        win.geometry("350x160")

        tk.Label(win, text="New Password (8+ chars)").pack(pady=10)
        entry = tk.Entry(win, show="*", width=30)
        entry.pack(pady=5)

        def do_change():
            newp = entry.get().strip()
            resp = tls_request({"action": "admin_change_password", "new_password": newp, **self._auth()})
            if resp.get("ok"):
                messagebox.showinfo("Success", "Password changed.")
                self.password = newp
                win.destroy()
            else:
                messagebox.showerror("Error", resp.get("error", "Failed"))

        tk.Button(win, text="Change", width=18, command=do_change).pack(pady=10)

if __name__ == "__main__":
    root = tk.Tk()
    AdminGUI(root)
    root.mainloop()
