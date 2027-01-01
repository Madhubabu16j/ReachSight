"""Open the app on the demo, capture the window to docs/screenshots/<name>.png, close. Windows; needs Pillow.

    python tools/screenshot.py [tab-index] [name]
"""
import os
import sys
import tkinter as tk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from PIL import ImageGrab  # noqa: E402

from reachsight import gui  # noqa: E402


def main():
    tab = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    name = sys.argv[2] if len(sys.argv) > 2 else "app"
    gui.dpi_aware()
    root = tk.Tk()
    app = gui.App(root)
    root.geometry("1400x860+20+20")
    app.demo()
    out = os.path.join(ROOT, "docs", "screenshots")
    os.makedirs(out, exist_ok=True)

    def snap():
        if app.result is None:
            root.after(300, snap)
            return
        app.nb.select(tab)
        if name != "app":
            app.guide.pack_forget()   # the demo note, shown on the main shot only
        if len(sys.argv) > 3:  # select a finding row, and give the gate list room
            kid = app.tree.get_children()[int(sys.argv[3])]
            app.tree.selection_set(kid)
            app.tree.see(kid)
            app.show()
            root.update()
            app.detail.master.paneconfigure(app.detail, height=420)
            root.update()
        root.lift()
        root.attributes("-topmost", True)
        root.update()
        root.after(900, grab)

    def grab():
        x, y = root.winfo_rootx(), root.winfo_rooty()
        img = ImageGrab.grab((x, y, x + root.winfo_width(), y + root.winfo_height()), all_screens=True)
        img.save(os.path.join(out, name + ".png"))
        print("saved", name, img.size, "rows:", len(app.tree.get_children()))
        root.destroy()
    root.after(500, snap)
    root.mainloop()


if __name__ == "__main__":
    main()
