"""Local desktop interface for OpenSiteGuard."""
from opensiteguard.config import VERSION, DEFAULTS, MAX_REQUESTS, MAX_PACKAGES
from opensiteguard.output import write_report
from threading import Event
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from opensiteguard import scan, scan_url
from dependency_checks import audit
from opensiteguard.reporting import rows


def run_scan(mode, target, authorized=False, online=False, limit=DEFAULTS.max_requests, packages=DEFAULTS.max_packages, cancel=None, redact_paths=False):
    if mode == 'Website':
        return scan_url(target, authorized, limit, cancel=cancel)
    if mode not in ('Local files', 'Dependencies', 'Full local scan'):
        raise ValueError('Unknown scan mode')
    root = Path(target)
    if not target.strip() or not root.is_dir():
        raise ValueError('Select an existing directory')
    if mode == 'Local files':
        return scan(root, cancel=cancel, redact_paths=redact_paths)
    report = audit(root, online, packages, cancel=cancel)
    if mode == 'Full local scan':
        report['findings'] = scan(root, cancel=cancel, redact_paths=redact_paths)
    return report


def export_report(report, path, kind):
    write_report(report, path, kind)


def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    root = tk.Tk()
    root.title(f'OpenSiteGuard {VERSION}')
    root.geometry('1050x720')
    root.minsize(720, 520)
    style = ttk.Style(root)
    style.theme_use('clam')
    style.configure('.', font=('TkDefaultFont', 11))
    style.configure('Treeview', rowheight=30)
    style.configure('Accent.TButton', background='#176b85', foreground='white', padding=9)
    root.configure(bg='#13263d')
    tk.Label(root, text='OpenSiteGuard', bg='#13263d', fg='white', font=('TkDefaultFont', 24, 'bold')).pack(anchor='w', padx=24, pady=(16,0))
    tk.Label(root, text=f'LOCAL SECURITY WORKSPACE  /  {VERSION}', bg='#13263d', fg='#b7d6e5').pack(anchor='w', padx=24, pady=(0,16))
    panel = ttk.Frame(root, padding=18); panel.pack(fill='both', expand=True)
    mode = tk.StringVar(value='Local files'); target = tk.StringVar(); authorized = tk.BooleanVar(); online = tk.BooleanVar(); redact = tk.BooleanVar(); limit = tk.StringVar(value=str(DEFAULTS.max_requests)); packages = tk.StringVar(value=str(DEFAULTS.max_packages))
    status = tk.StringVar(value='Ready. Scan only authorized projects.'); summary = tk.StringVar(value='No report yet'); search = tk.StringVar(); severity = tk.StringVar(value='all')
    cancel = Event()
    report = None; future = None; cached_rows = []; executor = ThreadPoolExecutor(max_workers=1)
    controls = ttk.Frame(panel); controls.pack(fill='x'); controls.columnconfigure(1, weight=1)
    ttk.Label(controls,text='Scan mode').grid(row=0,column=0,sticky='w',pady=4)
    combo = ttk.Combobox(controls,textvariable=mode,values=('Local files','Website','Dependencies','Full local scan'),state='readonly'); combo.grid(row=0,column=1,sticky='ew',padx=8)
    ttk.Label(controls,text='Target').grid(row=1,column=0,sticky='w')
    entry = ttk.Entry(controls,textvariable=target); entry.grid(row=1,column=1,sticky='ew',padx=8,pady=4)
    def browse():
        value = filedialog.askdirectory()
        if value: target.set(value)
    browse_btn = ttk.Button(controls,text='Browse…',command=browse); browse_btn.grid(row=1,column=2)
    auth = ttk.Checkbutton(controls,text='I own or am authorized to scan this website',variable=authorized); auth.grid(row=2,column=1,sticky='w')
    osv = ttk.Checkbutton(controls,text='Send package names and versions to OSV',variable=online); osv.grid(row=3,column=1,sticky='w')
    privacy = ttk.Checkbutton(controls,text="Hide local file paths",variable=redact); privacy.grid(row=4,column=1,sticky="w")
    limits = ttk.Frame(controls); limits.grid(row=5,column=1,sticky='w',pady=5)
    ttk.Label(limits,text='HTTP requests').pack(side='left'); req = ttk.Spinbox(limits,from_=1,to=MAX_REQUESTS,textvariable=limit,width=5); req.pack(side='left',padx=8)
    ttk.Label(limits,text='OSV packages').pack(side='left'); pkg = ttk.Spinbox(limits,from_=1,to=MAX_PACKAGES,textvariable=packages,width=5); pkg.pack(side='left',padx=8)
    def configure_mode(*_):
        website = mode.get() == 'Website'; deps = mode.get() in ('Dependencies','Full local scan')
        for widget, enabled in ((browse_btn,not website),(auth,website),(req,website),(osv,deps),(pkg,deps),(privacy,not website)):
            widget.configure(state='normal' if enabled else 'disabled')
        authorized.set(False); online.set(False); target.set('')
    combo.bind('<<ComboboxSelected>>',configure_mode); configure_mode()
    toolbar = ttk.Frame(panel); toolbar.pack(fill='x',pady=10)
    def refresh(*_):
        children = tree.get_children()
        if children: tree.delete(*children)
        if report is None: return
        for row in cached_rows:
            if (severity.get()=='all' or row[1]==severity.get()) and search.get().casefold() in ' '.join(row).casefold():
                tree.insert('', 'end', values=row)
    def poll():
        nonlocal report, future, cached_rows
        if not future.done(): root.after(100,poll); return
        try:
            report = future.result(); data = cached_rows = rows(report)
            summary.set('  |  '.join(f'{level.upper()}: {sum(r[1]==level for r in data)}' for level in ('high','medium','low','info','unknown')))
            status.set('Scan incomplete or offline. Review coverage notices.' if any(r[0]=='Coverage' for r in data) else 'Scan finished. A clean report is not a guarantee.')
            refresh(); html_btn.configure(state='normal'); json_btn.configure(state='normal')
        except Exception:
            status.set('Scan failed. Check target, permissions and connectivity.'); messagebox.showerror('Scan failed','Check target, permissions and connectivity.')
        finally:
            future=None; cancel_btn.configure(state="disabled"); start.configure(state='normal'); combo.configure(state='readonly')
    def launch():
        nonlocal future, report
        try:
            if mode.get()=='Website' and not authorized.get(): raise ValueError('Confirm authorization first.')
            args=(mode.get(),target.get(),authorized.get(),online.get(),int(limit.get()),int(packages.get()))
            if not args[1].strip(): raise ValueError('Select a target.')
        except ValueError as exc: messagebox.showerror('Invalid settings',str(exc)); return
        report=None; refresh(); summary.set('Scanning…'); status.set('Scan in progress…')
        for widget in (start,combo,html_btn,json_btn): widget.configure(state='disabled')
        cancel.clear(); cancel_btn.configure(state="normal"); future=executor.submit(run_scan,*args,cancel=cancel,redact_paths=redact.get()); root.after(100,poll)
    def save(kind):
        if report is None: return
        path=filedialog.asksaveasfilename(defaultextension='.'+kind.lower(),filetypes=[(kind,'*.'+kind.lower())])
        if path:
            try: export_report(report,path,kind); status.set('Report exported.')
            except OSError: messagebox.showerror('Export failed','Choose a new writable filename. Existing reports are not overwritten.')
    start=ttk.Button(toolbar,text='Run security scan',style='Accent.TButton',command=launch); start.pack(side='left')
    cancel_btn=ttk.Button(toolbar,text="Cancel scan",command=cancel.set,state="disabled"); cancel_btn.pack(side="left",padx=6)
    html_btn=ttk.Button(toolbar,text='Export HTML',command=lambda:save('HTML'),state='disabled'); html_btn.pack(side='right')
    json_btn=ttk.Button(toolbar,text='Export JSON',command=lambda:save('JSON'),state='disabled'); json_btn.pack(side='right',padx=6)
    ttk.Label(panel,textvariable=summary,font=('TkDefaultFont',12,'bold')).pack(anchor='w',pady=8)
    filters=ttk.Frame(panel); filters.pack(fill='x'); ttk.Label(filters,text='Search').pack(side='left'); ttk.Entry(filters,textvariable=search).pack(side='left',fill='x',expand=True,padx=8); ttk.Combobox(filters,textvariable=severity,values=('all','high','medium','low','info','unknown'),state='readonly',width=12).pack(side='right')
    table=ttk.Frame(panel); table.pack(fill='both',expand=True,pady=8)
    columns=('Category','Severity','Finding','Location','Recommendation'); tree=ttk.Treeview(table,columns=columns,show='headings'); tree.pack(side='left',fill='both',expand=True)
    for col,width in zip(columns,(100,75,170,170,280)): tree.heading(col,text=col); tree.column(col,width=width,minwidth=60)
    scroll=ttk.Scrollbar(table,orient='vertical',command=tree.yview); scroll.pack(side='right',fill='y'); tree.configure(yscrollcommand=scroll.set)
    def details(_):
        selected=tree.selection()
        if selected: messagebox.showinfo('Finding details','\n\n'.join(f'{k}: {v}' for k,v in zip(columns,tree.item(selected[0],'values'))))
    tree.bind('<Double-1>',details); search.trace_add('write',refresh); severity.trace_add('write',refresh)
    ttk.Label(panel,textvariable=status,wraplength=680).pack(anchor='w')
    def close():
        if future is not None: cancel.set(); status.set('Cancelling scan; waiting for current operation.'); return
        executor.shutdown(wait=False); root.destroy()
    root.protocol('WM_DELETE_WINDOW',close); root.mainloop()

if __name__ == '__main__':
    main()
