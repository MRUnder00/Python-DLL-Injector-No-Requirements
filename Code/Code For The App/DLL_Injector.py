import ctypes
import os
import subprocess
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from ctypes import wintypes


kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
psapi    = ctypes.WinDLL("psapi.dll",    use_last_error=True)
version  = ctypes.WinDLL("version.dll",  use_last_error=True)

PROCESS_ALL_ACCESS = 0x1F0FFF
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MEM_COMMIT  = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40

kernel32.OpenProcess.restype = ctypes.c_void_p
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.VirtualAllocEx.restype = ctypes.c_void_p
kernel32.VirtualAllocEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                    ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_char_p, ctypes.c_size_t,
                                        ctypes.POINTER(ctypes.c_size_t)]
kernel32.GetModuleHandleW.restype = ctypes.c_void_p
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetProcAddress.restype = ctypes.c_void_p
kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
kernel32.CreateRemoteThread.restype = ctypes.c_void_p
kernel32.CreateRemoteThread.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                        ctypes.c_void_p, ctypes.c_void_p,
                                        wintypes.DWORD, ctypes.c_void_p]
kernel32.IsWow64Process.restype = wintypes.BOOL
kernel32.IsWow64Process.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL)]
kernel32.TerminateProcess.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, wintypes.UINT]
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.GetSystemTimes.restype = wintypes.BOOL
kernel32.GetSystemTimes.argtypes = [ctypes.POINTER(wintypes.FILETIME),
                                    ctypes.POINTER(wintypes.FILETIME),
                                    ctypes.POINTER(wintypes.FILETIME)]
kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL
kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.c_void_p]

psapi.GetModuleBaseNameW.restype = wintypes.DWORD
psapi.GetModuleBaseNameW.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                     wintypes.LPWSTR, wintypes.DWORD]


TH32CS_SNAPPROCESS = 0x00000002

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]

kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]


kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                                wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]


user32 = ctypes.WinDLL("user32.dll", use_last_error=True)
user32.IsWindowVisible.restype = wintypes.BOOL
user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]

EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, ctypes.c_void_p, wintypes.LPARAM)
user32.EnumWindows.restype = wintypes.BOOL
user32.EnumWindows.argtypes = [EnumWindowsProc, wintypes.LPARAM]




def get_windowed_pids():
    """PIDs that own at least one visible top-level window -> 'App'."""
    result = set()
    def cb(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value:
                result.add(pid.value)
        return True
    user32.EnumWindows(EnumWindowsProc(cb), 0)
    return result

def get_publisher(exe_path):
    if not exe_path:
        return None
    size = wintypes.DWORD(0)
    size.value = version.GetFileVersionInfoSizeW(exe_path, None)
    if not size.value:
        return None
    data = ctypes.create_string_buffer(size.value)
    if not version.GetFileVersionInfoW(exe_path, 0, size.value, data):
        return None
    for lang_block in ("040904b0", "040904e4"):
        ptr = ctypes.c_void_p()
        length = wintypes.UINT(0)
        sub = f"\\StringFileInfo\\{lang_block}\\CompanyName"
        if version.VerQueryValueW(data, sub, ctypes.byref(ptr), ctypes.byref(length)) and ptr.value:
            return ctypes.wstring_at(ptr.value)
    return None

def get_exe_path(pid):
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        kernel32.CloseHandle(h)

class SystemStats:
    def __init__(self):
        self._last_cpu = None
        self.gpu_cmd = None
        sm = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                          "System32", "nvidia-smi.exe")
        if os.path.isfile(sm):
            self.gpu_cmd = sm

    def cpu_percent(self):
        idle = wintypes.FILETIME(); kern = wintypes.FILETIME(); user = wintypes.FILETIME()
        if not kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user)):
            return None
        cur = (idle.dwLowDateTime + (idle.dwHighDateTime << 32),
               kern.dwLowDateTime + (kern.dwHighDateTime << 32),
               user.dwLowDateTime + (user.dwHighDateTime << 32))
        if self._last_cpu is None:
            self._last_cpu = cur
            return None
        pi, pk, pu = self._last_cpu
        ci, ck, cu = cur
        d_total = (ck - pk) + (cu - pu)
        d_idle = ci - pi
        self._last_cpu = cur
        if d_total <= 0:
            return None
        return max(0.0, min(100.0, (d_total - d_idle) * 100.0 / d_total))

    def ram_percent(self):
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
                        ("ullTotalPhys", ctypes.c_uint64), ("ullAvailPhys", ctypes.c_uint64),
                        ("ullTotalPageFile", ctypes.c_uint64), ("ullAvailPageFile", ctypes.c_uint64),
                        ("ullTotalVirtual", ctypes.c_uint64), ("ullAvailVirtual", ctypes.c_uint64),
                        ("ullAvailExtendedVirtual", ctypes.c_uint64)]
        ms = MEMORYSTATUSEX()
        ms.dwLength = ctypes.sizeof(ms)
        if not kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            return None
        return float(ms.dwMemoryLoad)

    def gpu_percent(self):
        if not self.gpu_cmd:
            return None
        try:
            out = subprocess.run(
                [self.gpu_cmd, "--query-gpu=utilization.gpu",
                 "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=3,
                creationflags=subprocess.CREATE_NO_WINDOW
            ).stdout.strip().splitlines()
            if out:
                return float(out[0])
        except Exception:
            pass
        return None

def list_processes():
    procs = []
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap:
        raise OSError(f"CreateToolhelp32Snapshot failed. Win32 error: {ctypes.get_last_error()}")
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = entry.th32ProcessID
            if pid != 0:
                procs.append((pid, entry.szExeFile))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return sorted(procs, key=lambda x: x[1].lower())

def is_wow64(h_process):
    wow64 = wintypes.BOOL(False)
    if not kernel32.IsWow64Process(h_process, ctypes.byref(wow64)):
        return False
    return bool(wow64.value)

def inject(pid, dll_path):
    if not os.path.isfile(dll_path):
        raise FileNotFoundError("DLL not found!")

    h_process = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h_process:
        raise OSError(f"OpenProcess failed. Win32 error: {ctypes.get_last_error()}")

    try:
        is_64_os = "64" in os.environ.get("PROCESSOR_ARCHITECTURE", "") or \
                   "64" in os.environ.get("PROCESSOR_ARCHITEW6432", "")
        target_is_64bit = (not is_wow64(h_process)) if is_64_os else False

        if (ctypes.sizeof(ctypes.c_void_p) == 8) != target_is_64bit:
            raise RuntimeError(
                "Architecture mismatch! Target is "
                + ("64-bit" if target_is_64bit else "32-bit")
                + ". Run this script with Python "
                + ("x64" if target_is_64bit else "x86") + "."
            )

        dll_bytes = dll_path.encode("ascii") + b"\x00"

        addr = kernel32.VirtualAllocEx(h_process, None, len(dll_bytes),
                                       MEM_COMMIT | MEM_RESERVE,
                                       PAGE_EXECUTE_READWRITE)
        if not addr:
            raise OSError(f"VirtualAllocEx failed. Win32 error: {ctypes.get_last_error()}")

        written = ctypes.c_size_t(0)
        if not kernel32.WriteProcessMemory(h_process, addr, dll_bytes,
                                           len(dll_bytes), ctypes.byref(written)):
            raise OSError(f"WriteProcessMemory failed. Win32 error: {ctypes.get_last_error()}")

        h_kernel32 = kernel32.GetModuleHandleW("kernel32.dll")
        load_lib = kernel32.GetProcAddress(h_kernel32, b"LoadLibraryA")
        if not load_lib:
            raise OSError(f"GetProcAddress(LoadLibraryA) failed. Win32 error: {ctypes.get_last_error()}")

        h_thread = kernel32.CreateRemoteThread(h_process, None, 0,
                                               load_lib, addr, 0, None)
        if not h_thread:
            raise OSError(f"CreateRemoteThread failed. Win32 error: {ctypes.get_last_error()}")

        kernel32.CloseHandle(h_thread)
        return True
    finally:
        kernel32.CloseHandle(h_process)

def kill_process(pid):
    h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        raise OSError(f"OpenProcess failed. Win32 error: {ctypes.get_last_error()}")
    try:
        if not kernel32.TerminateProcess(h, 1):
            raise OSError(f"TerminateProcess failed. Win32 error: {ctypes.get_last_error()}")
    finally:
        kernel32.CloseHandle(h)




BG = "#000000"
PANEL = "#141414"
PANEL2 = "#1F1F1F"
ACCENT = "#7a1fd0"
ACCENT_LIGHT = "#9b45f5"
GREEN = "#00e676"
RED = "#ff1f1f"
WHITE = "#f4f4ff"
MUTED = "#9aa3c0"


root = tk.Tk()
root.title("PYTHON DLL INJECTOR")
root.geometry("1500x798")
root.minsize(15,15)
root.configure(bg=BG)


style = ttk.Style()
style.theme_use("clam")

style.configure("Proc.Treeview",
                background="#080b13", foreground=WHITE,
                fieldbackground="#080b13",
                rowheight=26, font=("Consolas", 10))
style.configure("Proc.Treeview.Heading",
                background=PANEL2, foreground=WHITE,
                font=("Segoe UI", 10, "bold"), relief="flat")
style.map("Proc.Treeview",
          background=[("selected", ACCENT)],
          foreground=[("selected", WHITE)])


console = None

def log(msg, color=GREEN):
    console.config(state="normal")
    console.tag_config(color, foreground=color)
    console.insert("end", time.strftime("[%H:%M:%S] ") + str(msg) + "\n", color)
    console.see("end")
    console.config(state="disabled")

def make_button(parent, text, command, color=ACCENT):
    return tk.Button(
        parent, text=text, command=command,
        bg=color, fg=WHITE,
        activebackground=ACCENT_LIGHT,
        activeforeground=WHITE,
        relief="flat", bd=0,
        padx=14, pady=9,
        cursor="hand2",
        font=("Segoe UI", 10, "bold")
    )

def label(parent, text, size=11, color=WHITE, bold=False):
    return tk.Label(parent, text=text, bg=parent["bg"], fg=color,
                    font=("Segoe UI", size, "bold" if bold else "normal"))

def section(parent, text):
    label(parent, text, 13, ACCENT_LIGHT, True).pack(anchor="w", padx=15, pady=(15, 8))


header = tk.Frame(root, bg=BG)
header.pack(fill="x", padx=22, pady=(12, 6))
label(header, "DLL INJECTOR", 22, WHITE, True).pack(side="left")
label(header, "PYTHON / V3.3", 10, GREEN, True).pack(side="right")

stats_frame = tk.Frame(root, bg=PANEL)
stats_frame.pack(fill="x", padx=12, pady=(0, 6))

stats = SystemStats()

stats_widgets = {}
for name in ("CPU", "RAM", "GPU"):
    cell = tk.Frame(stats_frame, bg=PANEL)
    cell.pack(side="left", fill="both", expand=True, padx=6, pady=8)
    label(cell, name, 9, MUTED, True).pack(anchor="w", padx=10)
    value = label(cell, "--", 15, GREEN, True)
    value.pack(anchor="w", padx=10)
    stats_widgets[name] = value

def fmt_pct(v):
    return "--" if v is None else f"{v:.0f}%"

def update_stats():
    cpu = stats.cpu_percent()
    if cpu is not None:
        stats_widgets["CPU"].config(text=fmt_pct(cpu),
                                    fg=RED if cpu > 85 else GREEN)
    ram = stats.ram_percent()
    if ram is not None:
        stats_widgets["RAM"].config(text=fmt_pct(ram),
                                    fg=RED if ram > 90 else GREEN)
    gpu = stats.gpu_percent()
    stats_widgets["GPU"].config(text=fmt_pct(gpu),
                                fg=GREEN if gpu is not None else MUTED)
    root.after(1000, update_stats)


main = tk.Frame(root, bg=BG)
main.pack(fill="both", expand=True, padx=12)

right = tk.Frame(main, bg=PANEL, width=280)
right.pack(side="right", fill="y", padx=6, pady=6)
right.pack_propagate(False)

left = tk.Frame(main, bg=PANEL)
left.pack(side="left", fill="both", expand=True, padx=6, pady=6)


section(left, "PROCESSES")

SEARCH_PLACEHOLDER = "Search process name or PID..."

search_entry = tk.Entry(
    left, bg=PANEL2, fg=MUTED,
    insertbackground=WHITE, font=("Segoe UI", 11),
    relief="flat"
)
search_entry.pack(fill="x", padx=15, pady=(0, 8), ipady=5)
search_entry.insert(0, SEARCH_PLACEHOLDER)

def get_search_text():
    """Returns the real search text, or '' if the placeholder is showing."""
    text = search_entry.get().strip()
    if text == SEARCH_PLACEHOLDER:
        return ""
    return text

def search_focus_in(event):
    if search_entry.get() == SEARCH_PLACEHOLDER:
        search_entry.delete(0, tk.END)
        search_entry.config(fg=WHITE)

def search_focus_out(event):
    if not search_entry.get().strip():
        search_entry.delete(0, tk.END)
        search_entry.config(fg=MUTED)
        search_entry.insert(0, SEARCH_PLACEHOLDER)
        apply_filter("")

def on_search(event):
    apply_filter(get_search_text())

search_entry.bind("<FocusIn>", search_focus_in)
search_entry.bind("<FocusOut>", search_focus_out)
search_entry.bind("<KeyRelease>", on_search)

tree_frame = tk.Frame(left, bg=PANEL)
tree_frame.pack(fill="both", expand=True, padx=15, pady=(0, 15))

vsb = tk.Scrollbar(tree_frame, orient="vertical")
vsb.pack(side="right", fill="y")
hsb = tk.Scrollbar(tree_frame, orient="horizontal")
hsb.pack(side="bottom", fill="x")

process_tree = ttk.Treeview(
    tree_frame, style="Proc.Treeview",
    columns=("name", "pid", "type", "publisher"),
    show="headings",
    yscrollcommand=vsb.set,
    xscrollcommand=hsb.set
)

process_tree.heading("name", text="Process")
process_tree.heading("pid", text="PID")
process_tree.heading("type", text="Type")
process_tree.heading("publisher", text="Publisher")

process_tree.column("name", width=220, minwidth=140, anchor="w", stretch=True)
process_tree.column("pid", width=55, minwidth=55, anchor="w", stretch=False)
process_tree.column("type", width=105, minwidth=105, anchor="w", stretch=False)
process_tree.column("publisher", width=180, minwidth=120, anchor="w", stretch=True)

process_tree.pack(side="left", fill="both", expand=True)
vsb.config(command=process_tree.yview)
hsb.config(command=process_tree.xview)

procs = []  

def apply_filter(match=""):
    process_tree.delete(*process_tree.get_children())
    shown = 0
    match_l = match.lower()
    for pid, name, ptype, publisher in procs:
        if match and match_l not in name.lower() and match != str(pid):
            continue
        process_tree.insert("", "end",
                            values=(name, pid, ptype, publisher))
        shown += 1
    return shown

def refresh_list(match=""):
    global procs
    try:
        raw = list_processes()
        windowed = get_windowed_pids()
        new_procs = []
        for pid, name in raw:
            ptype = "App" if pid in windowed else "Background"
            path = get_exe_path(pid)
            publisher = get_publisher(path) or "Unknown"
            new_procs.append((pid, name, ptype, publisher))
        procs = new_procs
        shown = apply_filter(match)
        log(f"Process list refreshed ({shown} shown / {len(procs)} total)")
    except Exception as ex:
        log("REFRESH ERROR: " + str(ex), RED)

def get_selection():
    """Returns (pid, name, ptype, publisher) of the selected row, or None."""
    sel = process_tree.selection()
    if not sel:
        return None
    vals = process_tree.item(sel[0], "values")
    if len(vals) < 4:
        return None
    try:
        pid = int(vals[1])
    except ValueError:
        return None
    return (pid, vals[0], vals[2], vals[3])

def on_select(event):
    item = get_selection()
    if item is None:
        return
    pid, name, ptype, publisher = item
    info_label.config(text=f"{name}\nPID: {pid} | {ptype}\nPublisher: {publisher}")
    log(f"Selected: {name} (PID {pid}, {ptype})", MUTED)

process_tree.bind("<<TreeviewSelect>>", on_select)




section(right, "DLL PAYLOAD")

dll_entry = tk.Entry(
    right, bg=PANEL2, fg=WHITE,
    insertbackground=WHITE, font=("Segoe UI", 10),
    relief="flat"
)
dll_entry.pack(fill="x", padx=15, ipady=5)

def browse_dll():
    path = filedialog.askopenfilename(filetypes=[("DLL files", "*.dll")])
    if path:
        dll_entry.delete(0, tk.END)
        dll_entry.insert(0, path)
        log("DLL selected: " + path)

def on_inject():
    item = get_selection()
    if item is None:
        messagebox.showwarning("Info", "Select process!")
        return
    try:
        pid, name = item[0], item[1]
        dll_path = dll_entry.get().strip()
        if not dll_path:
            messagebox.showwarning("Info", "Select a DLL first!")
            return
        log(f"Injecting into {name} (PID {pid})...")
        inject(pid, dll_path)
        log(f"Injected {os.path.basename(dll_path)} into {name} (PID {pid})")
        messagebox.showinfo("Done", "DLL injected successfully.")
    except Exception as ex:
        log("ERROR: " + str(ex), RED)
        messagebox.showerror("Error", str(ex))

def on_kill():
    item = get_selection()
    if item is None:
        messagebox.showwarning("Info", "Select process!")
        return
    try:
        pid, name = item[0], item[1]
        if not messagebox.askyesno("Confirm", f"Kill {name} (PID {pid})?"):
            return
        kill_process(pid)
        log(f"Killed {name} (PID {pid})", RED)
        root.after(300, lambda: refresh_list(get_search_text()))
    except Exception as ex:
        log("ERROR: " + str(ex), RED)
        messagebox.showerror("Error", str(ex))

def on_refresh():
    refresh_list(get_search_text())

make_button(right, "BROWSE DLL...", browse_dll).pack(fill="x", padx=15, pady=8)
make_button(right, "INJECT", on_inject).pack(fill="x", padx=15, pady=5)
make_button(right, "REFRESH LIST", on_refresh).pack(fill="x", padx=15, pady=5)
make_button(right, "KILL PROCESS", on_kill, color=RED).pack(fill="x", padx=15, pady=5)

section(right, "TARGET INFO")

info_label = label(right, "No process selected", 10, MUTED)
info_label.pack(anchor="w", padx=15)

note = label(right, "Type = App (has a window)\nor Background process.\nPublisher from file\nversion info.", 9, MUTED)
note.pack(anchor="w", padx=15, pady=(8, 0))




console_frame = tk.Frame(root, bg="#080b13")
console_frame.pack(fill="x", padx=12, pady=8)

label(console_frame, "EVENT CONSOLE", 10, GREEN, True).pack(anchor="w", padx=10, pady=(5, 2))

console = tk.Text(
    console_frame, height=6,
    bg="#05070c", fg=GREEN,
    font=("Consolas", 9),
    state="disabled",
    insertbackground=WHITE,
    relief="flat", highlightthickness=0
)
console.pack(fill="x", padx=10, pady=(0, 5))


log("DLL INJECTOR STARTED")
log("Standard library only")
refresh_list()
update_stats()

root.mainloop()