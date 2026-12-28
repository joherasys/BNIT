/* BNIT's window. All the real work is in core.c. */
#define COBJMACROS
#include "core.h"
#include "resource.h"
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <stdlib.h>
#include <stdio.h>
#include <wchar.h>

#define WM_PROG (WM_APP + 1)
#define WM_FINISHED (WM_APP + 2)
#define PATHCH 32768

typedef struct { int open; wchar_t **items; int n; wchar_t *path; wchar_t pass[BN_MAX_PASS + 1]; BOOL locked, replace, other; BnResult r; wchar_t made[PATHCH]; BnJob j; DWORD last; } Work;

static HWND W, LV, BAR; static HFONT FONT; static UINT DPI = 96;
static Work *BUSY; static BOOL CLOSING; static HINSTANCE HI;
static BnInfo ONE; static BOOL HAVEONE;

static int S(int v) { return MulDiv(v, (int)DPI, 96); }
static HWND C(int id) { return GetDlgItem(W, id); }

/* ---------- the list ---------- */

static int count(void) { return ListView_GetItemCount(LV); }
static wchar_t *item(int i) { LVITEMW v = { .mask = LVIF_PARAM, .iItem = i }; ListView_GetItem(LV, &v); return (wchar_t *)v.lParam; }
static BOOL isdir(const wchar_t *p) { wchar_t *f = bn_fullpath(p); DWORD a = GetFileAttributesW(f); free(f); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }

static void refresh(void)
{
    static wchar_t t[1600]; wchar_t err[1200]; int n = count(); BOOL b = BUSY != NULL;
    HAVEONE = n == 1 && !isdir(item(0));
    if (n == 0) wcscpy(t, L"");
    else if (HAVEONE) {
        if (bn_identify(item(0), &ONE, err, 1200)) swprintf(t, 1600, L"Inside this file: %ls.", ONE.what);
        else { HAVEONE = FALSE; wcscpy(t, err); }
    } else if (n == 1) wcscpy(t, L"The whole folder goes into one .bin.");
    else swprintf(t, 1600, L"%d items. They all go into one .bin.", n);
    if (!b) SetWindowTextW(C(IDC_INFO), t);
    EnableWindow(C(IDC_ADDFILES), !b); EnableWindow(C(IDC_ADDFOLDER), !b); EnableWindow(LV, !b);
    EnableWindow(C(IDC_REMOVE), !b && ListView_GetSelectedCount(LV)); EnableWindow(C(IDC_CLEAR), !b && n);
    EnableWindow(C(IDC_PACK), !b && n); EnableWindow(C(IDC_OPENBIN), !b && (n == 0 || HAVEONE));
    ShowWindow(C(IDC_PACK), b ? SW_HIDE : SW_SHOW); ShowWindow(C(IDC_OPENBIN), b ? SW_HIDE : SW_SHOW);
    ShowWindow(BAR, b ? SW_SHOW : SW_HIDE); ShowWindow(C(IDCANCEL), b ? SW_SHOW : SW_HIDE);
}

static void add(const wchar_t *p)
{
    for (int i = 0; i < count(); i++) if (!_wcsicmp(item(i), p)) return;
    const wchar_t *s = wcsrchr(p, L'\\'); s = s && s[1] ? s + 1 : p;
    SHFILEINFOW fi = { 0 };
    SHGetFileInfoW(p, isdir(p) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL, &fi, sizeof fi, SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES);
    LVITEMW v = { .mask = LVIF_TEXT | LVIF_PARAM | LVIF_IMAGE, .iItem = count(), .pszText = (wchar_t *)s, .lParam = (LPARAM)_wcsdup(p), .iImage = fi.iIcon };
    int i = ListView_InsertItem(LV, &v);
    wchar_t dir[600]; _snwprintf_s(dir, 600, _TRUNCATE, L"%.*ls", (int)(s - p), p);
    ListView_SetItemText(LV, i, 1, dir);
}

/* ---------- file and folder pickers ---------- */

enum { PICK_FILES, PICK_FOLDER, PICK_BIN, PICK_SAVE };
static int pick(HWND owner, int kind, wchar_t *out, size_t cch)
{
    IFileDialog *d = NULL; FILEOPENDIALOGOPTIONS o; int got = 0;
    HRESULT hr = kind == PICK_SAVE ? CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&d)
                                   : CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&d);
    if (FAILED(hr)) return 0;
    IFileDialog_GetOptions(d, &o); o |= FOS_FORCEFILESYSTEM;
    if (kind == PICK_FILES) o |= FOS_ALLOWMULTISELECT;
    if (kind == PICK_FOLDER) o |= FOS_PICKFOLDERS;
    if (kind == PICK_SAVE) o &= ~FOS_OVERWRITEPROMPT;      /* asked once, when Pack is clicked */
    IFileDialog_SetOptions(d, o);
    static const COMDLG_FILTERSPEC f[] = { { L"BIN files (*.bin)", L"*.bin" }, { L"All files", L"*.*" } };
    if (kind == PICK_BIN || kind == PICK_SAVE) IFileDialog_SetFileTypes(d, kind == PICK_BIN ? 2 : 1, f);
    if (kind == PICK_SAVE) { const wchar_t *s = wcsrchr(out, L'\\'); IFileDialog_SetDefaultExtension(d, L"bin"); IFileDialog_SetFileName(d, s ? s + 1 : out); }
    if (SUCCEEDED(IFileDialog_Show(d, owner))) {
        if (kind == PICK_FILES) {
            IShellItemArray *a; DWORD n = 0;
            if (SUCCEEDED(IFileOpenDialog_GetResults((IFileOpenDialog *)d, &a))) {
                IShellItemArray_GetCount(a, &n);
                for (DWORD i = 0; i < n; i++) { IShellItem *it; wchar_t *p; if (SUCCEEDED(IShellItemArray_GetItemAt(a, i, &it))) { if (SUCCEEDED(IShellItem_GetDisplayName(it, SIGDN_FILESYSPATH, &p))) { add(p); got++; CoTaskMemFree(p); } IShellItem_Release(it); } }
                IShellItemArray_Release(a);
            }
        } else {
            IShellItem *it; wchar_t *p;
            if (SUCCEEDED(IFileDialog_GetResult(d, &it))) { if (SUCCEEDED(IShellItem_GetDisplayName(it, SIGDN_FILESYSPATH, &p))) { if (wcslen(p) < cch) { wcscpy(out, p); got = 1; } CoTaskMemFree(p); } IShellItem_Release(it); }
        }
    }
    IFileDialog_Release(d);
    return got;
}

/* ---------- the two questions dialogs ---------- */

static void center(HWND d)
{
    RECT a, b; GetWindowRect(W, &a); GetWindowRect(d, &b);
    SetWindowPos(d, NULL, a.left + ((a.right - a.left) - (b.right - b.left)) / 2, a.top + ((a.bottom - a.top) - (b.bottom - b.top)) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
}
static void warn(HWND d, const wchar_t *t) { MessageBoxW(d, t, L"BNIT", MB_ICONWARNING); }

static void show_pass(HWND d)
{
    wchar_t ch = IsDlgButtonChecked(d, IDC_SHOW) ? 0 : 0x25CF;
    for (int id = IDC_P1; id <= IDC_P2; id++) { HWND h = GetDlgItem(d, id); if (h) { SendMessageW(h, EM_SETPASSWORDCHAR, ch, 0); InvalidateRect(h, NULL, TRUE); } }
}
static void wipe_fields(HWND d) { SetDlgItemTextW(d, IDC_P1, L""); if (GetDlgItem(d, IDC_P2)) SetDlgItemTextW(d, IDC_P2, L""); }

static void pack_state(HWND d)
{
    BOOL on = IsDlgButtonChecked(d, IDC_LOCK) == BST_CHECKED;
    static const int ids[] = { IDC_L1, IDC_P1, IDC_L2, IDC_P2, IDC_SHOW };
    for (int i = 0; i < 5; i++) EnableWindow(GetDlgItem(d, ids[i]), on);
    SetDlgItemTextW(d, IDC_WARN, on
        ? L"If you forget the passphrase, nobody can open this file. There is no recovery. Use at least 10 characters; four or more unrelated words work well."
        : L"Without a passphrase, anyone who has BNIT can open this file.");
}

static INT_PTR CALLBACK dlg(HWND d, UINT m, WPARAM w, LPARAM l)
{
    Work *k = (Work *)GetWindowLongPtrW(d, DWLP_USER);
    if (m == WM_INITDIALOG) {
        k = (Work *)l; SetWindowLongPtrW(d, DWLP_USER, l);
        SendDlgItemMessageW(d, IDC_PATH, EM_SETLIMITTEXT, PATHCH - 8, 0); SetDlgItemTextW(d, IDC_PATH, k->path);
        SendDlgItemMessageW(d, IDC_P1, EM_SETLIMITTEXT, BN_MAX_PASS, 0);
        if (k->open) {
            wchar_t t[900]; const wchar_t *s = wcsrchr(k->items[0], L'\\');
            swprintf(t, 900, L"%.300ls\nInside: %ls.", s ? s + 1 : k->items[0], ONE.what); SetDlgItemTextW(d, IDC_WHAT, t);
            if (!k->locked) { ShowWindow(GetDlgItem(d, IDC_L1), SW_HIDE); ShowWindow(GetDlgItem(d, IDC_P1), SW_HIDE); ShowWindow(GetDlgItem(d, IDC_SHOW), SW_HIDE); }
        } else { SendDlgItemMessageW(d, IDC_P2, EM_SETLIMITTEXT, BN_MAX_PASS, 0); pack_state(d); }
        show_pass(d); center(d);
        if (k->open && k->locked) { SetFocus(GetDlgItem(d, IDC_P1)); return FALSE; }
        if (k->open) { SetFocus(GetDlgItem(d, IDOK)); return FALSE; }
        return TRUE;
    }
    if (m != WM_COMMAND) return FALSE;
    switch (LOWORD(w)) {
    case IDC_BROWSE: { wchar_t *p = calloc(PATHCH, sizeof *p); GetDlgItemTextW(d, IDC_PATH, p, PATHCH); if (pick(d, k->open ? PICK_FOLDER : PICK_SAVE, p, PATHCH - 8)) SetDlgItemTextW(d, IDC_PATH, p); free(p); return TRUE; }
    case IDC_LOCK: pack_state(d); if (IsDlgButtonChecked(d, IDC_LOCK)) SetFocus(GetDlgItem(d, IDC_P1)); return TRUE;
    case IDC_SHOW: show_pass(d); return TRUE;
    case IDCANCEL: wipe_fields(d); EndDialog(d, 0); return TRUE;
    case IDOK: {
        wchar_t p2[BN_MAX_PASS + 1] = L"";
        GetDlgItemTextW(d, IDC_PATH, k->path, PATHCH - 8);
        PathUnquoteSpacesW(k->path);
        if (PathIsRelativeW(k->path) || !k->path[0]) { warn(d, L"Choose a full place on this computer, for example with Browse."); return TRUE; }
        if (k->open) {
            if (!isdir(k->path)) { warn(d, L"That folder does not exist. Choose another one."); return TRUE; }
            if (k->locked) {
                GetDlgItemTextW(d, IDC_P1, k->pass, BN_MAX_PASS + 1);
                if (!k->pass[0]) { warn(d, L"This file is locked. Type its passphrase."); return TRUE; }
            }
        } else {
            size_t n = wcslen(k->path);
            if (k->path[n - 1] == L'\\' || isdir(k->path)) { warn(d, L"Type a name for the .bin, not only a folder."); return TRUE; }
            if (n < 4 || _wcsicmp(k->path + n - 4, L".bin")) wcscat(k->path, L".bin");
            k->locked = IsDlgButtonChecked(d, IDC_LOCK) == BST_CHECKED;
            if (k->locked) {
                GetDlgItemTextW(d, IDC_P1, k->pass, BN_MAX_PASS + 1); GetDlgItemTextW(d, IDC_P2, p2, BN_MAX_PASS + 1);
                BOOL eq = !wcscmp(k->pass, p2); SecureZeroMemory(p2, sizeof p2);
                if (wcslen(k->pass) < BN_MIN_PASS) { warn(d, L"Use at least 10 characters for the passphrase."); return TRUE; }
                if (!eq) { warn(d, L"The two passphrases are not the same. Type them again."); return TRUE; }
            }
            wchar_t *f = bn_fullpath(k->path); k->replace = GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES; free(f);
            if (k->replace) {
                if (MessageBoxW(d, L"A file with that name already exists. Replace it?", L"BNIT", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) return TRUE;
            }
        }
        wipe_fields(d); EndDialog(d, 1); return TRUE; }
    }
    return FALSE;
}

/* ---------- running a job ---------- */

static void on_progress(void *ctx, BnPhase ph, uint64_t done, uint64_t total)
{
    Work *k = ctx; DWORD now = GetTickCount();
    if (now - k->last < 80) return;
    k->last = now;
    PostMessageW(W, WM_PROG, ph, total ? (LPARAM)((double)done / (double)total * 1000) : 0);
}

static DWORD WINAPI worker(void *arg)
{
    Work *k = arg; const wchar_t *pw = k->locked ? k->pass : NULL;
    k->r = !k->open ? bn_pack(&k->j, k->items, k->n, k->path, pw, k->replace)
         : k->other ? bn_open_other(&k->j, k->items[0], k->path, pw, k->made, PATHCH)
         : bn_unpack(&k->j, k->items[0], k->path, pw, k->made, PATHCH);
    SecureZeroMemory(k->pass, sizeof k->pass);
    PostMessageW(W, WM_FINISHED, 0, (LPARAM)k);
    return 0;
}

static void drop_work(Work *k) { SecureZeroMemory(k->pass, sizeof k->pass); for (int i = 0; i < k->n; i++) free(k->items[i]); free(k->items); free(k->path); free(k); }

static void start(Work *k)
{
    if (!DialogBoxParamW(HI, MAKEINTRESOURCEW(k->open ? IDD_OPEN : IDD_PACK), W, dlg, (LPARAM)k)) { drop_work(k); return; }
    k->j.progress = on_progress; k->j.ctx = k; k->j.cancel = 0; BUSY = k;
    SendMessageW(BAR, PBM_SETPOS, 0, 0); SetWindowTextW(C(IDC_INFO), k->locked ? L"Preparing the passphrase..." : L"Starting...");
    refresh(); SetFocus(C(IDCANCEL));
    HANDLE t = CreateThread(NULL, 0, worker, k, 0, NULL);
    if (t) CloseHandle(t); else { k->r = BN_ERR; wcscpy(k->j.err, L"Windows could not start the job."); PostMessageW(W, WM_FINISHED, 0, (LPARAM)k); }
}

static Work *new_work(int open) { Work *k = calloc(1, sizeof *k); if (!k || !(k->path = calloc(PATHCH, sizeof *k->path))) { warn(W, L"There is not enough memory."); ExitProcess(1); } k->open = open; return k; }

static void begin_pack(void)
{
    int n = count(); if (!n) return;
    Work *k = new_work(0); k->n = n; k->items = calloc((size_t)n, sizeof *k->items);
    for (int i = 0; i < n; i++) k->items[i] = _wcsdup(item(i));
    /* Suggest a free name next to the first item. */
    const wchar_t *f = k->items[0], *s = wcsrchr(f, L'\\'); wchar_t dir[4096], base[300];
    if (s && s[1] && s - f < 3000) { _snwprintf_s(dir, 4096, _TRUNCATE, L"%.*ls", (int)(s - f), f); _snwprintf_s(base, 300, _TRUNCATE, L"%ls", s + 1); if (!isdir(f)) PathRemoveExtensionW(base); }
    else { SHGetFolderPathW(NULL, CSIDL_DESKTOPDIRECTORY, NULL, 0, dir); wcscpy(base, L"Packed"); }
    for (int i = 1; i < 1000; i++) {
        if (i == 1) swprintf(k->path, PATHCH, L"%ls\\%ls.bin", dir, base); else swprintf(k->path, PATHCH, L"%ls\\%ls (%d).bin", dir, base, i);
        wchar_t *full = bn_fullpath(k->path); BOOL taken = GetFileAttributesW(full) != INVALID_FILE_ATTRIBUTES; free(full);
        if (!taken) break;
    }
    start(k);
}

static void begin_open(const wchar_t *dest)
{
    if (count() == 0) { wchar_t *p = calloc(PATHCH, sizeof *p); if (pick(W, PICK_BIN, p, PATHCH)) add(p); free(p); refresh(); }
    if (count() != 1 || !HAVEONE) return;
    refresh(); if (!HAVEONE) return;
    if (ONE.kind == BK_INFO) { wchar_t t[600]; swprintf(t, 600, L"BNIT can't open this file. It is %ls.", ONE.what); MessageBoxW(W, t, L"BNIT", MB_ICONINFORMATION); return; }
    if (ONE.kind == BK_BNIT_NEWER) { MessageBoxW(W, L"This .bin was made by a newer BNIT. Get the latest version to open it.", L"BNIT", MB_ICONINFORMATION); return; }
    Work *k = new_work(1); k->n = 1; k->items = calloc(1, sizeof *k->items); k->items[0] = _wcsdup(item(0));
    k->locked = ONE.kind == BK_BNIT_LOCKED || ONE.kind == BK_OPENSSL; k->other = ONE.kind != BK_BNIT && ONE.kind != BK_BNIT_LOCKED;
    if (dest) wcscpy(k->path, dest);
    else { const wchar_t *s = wcsrchr(k->items[0], L'\\'); size_t n = s ? (size_t)(s - k->items[0]) : 0; if (n == 2) n = 3; if (n >= PATHCH - 8) n = 0; wcsncpy(k->path, k->items[0], n); }
    start(k);
}

static void show_in_folder(const wchar_t *p)
{
    PIDLIST_ABSOLUTE id = ILCreateFromPathW(p);
    if (id) { SHOpenFolderAndSelectItems(id, 0, NULL, 0); ILFree(id); }
}

static void finished(Work *k)
{
    BUSY = NULL; SetWindowTextW(W, L"BNIT"); refresh();
    if (CLOSING) { drop_work(k); DestroyWindow(W); return; }
    if (k->r == BN_CANCEL) SetWindowTextW(C(IDC_INFO), L"Cancelled. Nothing was changed, and the unfinished copy was removed.");
    else if (k->r != BN_OK) {
        MessageBoxW(W, k->j.err, L"BNIT", MB_ICONWARNING);
        if (k->r == BN_BADPASS && k->open) { wchar_t *d = _wcsdup(k->path); drop_work(k); begin_open(d); free(d); return; }
    } else {
        const wchar_t *res = k->open ? k->made : k->path, *nm = wcsrchr(res, L'\\'); wchar_t t[2000], h[400]; int b = 0;
        _snwprintf_s(h, 400, _TRUNCATE, L"%ls is ready", nm ? nm + 1 : res);
        if (!k->open) _snwprintf_s(t, 2000, _TRUNCATE, L"BNIT read it back and it opens correctly.\n\nYour originals are still where they were%ls%ls%ls", k->locked ? L", and they are not locked." : L".", k->j.note[0] ? L"\n\n" : L"", k->j.note);
        else _snwprintf_s(t, 2000, _TRUNCATE, L"%llu %ls opened.%ls%ls", (unsigned long long)k->j.files, k->j.files == 1 ? L"file" : L"files", k->j.note[0] ? L"\n\n" : L"", k->j.note);
        TASKDIALOG_BUTTON bt[] = { { 100, L"Show in folder" } };
        TASKDIALOGCONFIG c = { .cbSize = sizeof c, .hwndParent = W, .hInstance = HI, .dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW | TDF_ALLOW_DIALOG_CANCELLATION,
            .dwCommonButtons = TDCBF_CLOSE_BUTTON, .pszWindowTitle = L"BNIT", .pszMainIcon = MAKEINTRESOURCEW(1), .pszMainInstruction = h, .pszContent = t, .cButtons = 1, .pButtons = bt, .nDefaultButton = 100 };
        TaskDialogIndirect(&c, &b, NULL, NULL);
        if (b == 100) show_in_folder(res);
    }
    drop_work(k);
}

/* ---------- the window ---------- */

static void layout(void)
{
    RECT r; GetClientRect(W, &r); int w = r.right, h = r.bottom, m = S(12), bh = S(30), x = m;
    static const int top[][2] = { { IDC_ADDFILES, 100 }, { IDC_ADDFOLDER, 110 }, { IDC_REMOVE, 90 }, { IDC_CLEAR, 80 } };
    for (int i = 0; i < 4; i++) { MoveWindow(C(top[i][0]), x, m, S(top[i][1]), bh, TRUE); x += S(top[i][1] + 8); }
    int bottom = h - m - S(36), info = bottom - S(12) - S(38), ly = m + bh + S(10);
    MoveWindow(LV, m, ly, w - 2 * m, info - S(8) - ly, TRUE);
    MoveWindow(C(IDC_INFO), m, info, w - 2 * m, S(38), TRUE);
    int half = (w - 3 * m) / 2;
    MoveWindow(C(IDC_PACK), m, bottom, half, S(36), TRUE); MoveWindow(C(IDC_OPENBIN), 2 * m + half, bottom, w - 3 * m - half, S(36), TRUE);
    MoveWindow(BAR, m, bottom + S(8), w - 3 * m - S(100), S(20), TRUE); MoveWindow(C(IDCANCEL), w - m - S(100), bottom, S(100), S(36), TRUE);
    RECT l; GetClientRect(LV, &l); ListView_SetColumnWidth(LV, 0, l.right * 2 / 5); ListView_SetColumnWidth(LV, 1, l.right - l.right * 2 / 5);
}

static void set_font(void)
{
    NONCLIENTMETRICSW n = { .cbSize = sizeof n }; SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof n, &n, 0, DPI);
    HFONT old = FONT; FONT = CreateFontIndirectW(&n.lfMessageFont);
    for (HWND c = GetWindow(W, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) SendMessageW(c, WM_SETFONT, (WPARAM)FONT, TRUE);
    if (old) DeleteObject(old);
}

static void mk(const wchar_t *cls, const wchar_t *t, DWORD st, int id) { CreateWindowExW(0, cls, t, WS_CHILD | st, 0, 0, 0, 0, W, (HMENU)(INT_PTR)id, HI, NULL); }

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_CREATE: {
        W = h; DPI = GetDpiForWindow(h);
        mk(L"BUTTON", L"Add &files...", WS_VISIBLE | WS_TABSTOP, IDC_ADDFILES); mk(L"BUTTON", L"Add f&older...", WS_VISIBLE | WS_TABSTOP, IDC_ADDFOLDER);
        mk(L"BUTTON", L"&Remove", WS_VISIBLE | WS_TABSTOP, IDC_REMOVE); mk(L"BUTTON", L"C&lear", WS_VISIBLE | WS_TABSTOP, IDC_CLEAR);
        LV = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"Files and folders", WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER | LVS_SHAREIMAGELISTS, 0, 0, 0, 0, h, (HMENU)IDC_LIST, HI, NULL);
        ListView_SetExtendedListViewStyle(LV, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        SHFILEINFOW fi; ListView_SetImageList(LV, (HIMAGELIST)SHGetFileInfoW(L"x", FILE_ATTRIBUTE_NORMAL, &fi, sizeof fi, SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES), LVSIL_SMALL);
        LVCOLUMNW c = { .mask = LVCF_TEXT | LVCF_WIDTH, .cx = 100, .pszText = L"Name" }; ListView_InsertColumn(LV, 0, &c); c.pszText = L"Where"; ListView_InsertColumn(LV, 1, &c);
        mk(L"STATIC", L"", WS_VISIBLE | SS_NOPREFIX | SS_EDITCONTROL, IDC_INFO);
        mk(L"BUTTON", L"&Pack into one .bin...", WS_VISIBLE | WS_TABSTOP, IDC_PACK); mk(L"BUTTON", L"Open a .&bin...", WS_VISIBLE | WS_TABSTOP, IDC_OPENBIN);
        mk(PROGRESS_CLASSW, L"", 0, IDC_BAR); BAR = C(IDC_BAR); SendMessageW(BAR, PBM_SETRANGE32, 0, 1000);
        mk(L"BUTTON", L"Cancel", WS_TABSTOP, IDCANCEL);
        set_font(); DragAcceptFiles(h, TRUE); refresh();
        return 0; }
    case WM_SIZE: layout(); return 0;
    case WM_GETMINMAXINFO: ((MINMAXINFO *)l)->ptMinTrackSize = (POINT){ S(480), S(340) }; return 0;
    case WM_DPICHANGED: { RECT *r = (RECT *)l; DPI = HIWORD(w); set_font(); SetWindowPos(h, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE); layout(); return 0; }
    case WM_CTLCOLORSTATIC: SetBkMode((HDC)w, TRANSPARENT); return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_DROPFILES: {
        HDROP d = (HDROP)w; UINT n = DragQueryFileW(d, 0xFFFFFFFF, NULL, 0);
        for (UINT i = 0; i < n && !BUSY; i++) { UINT k = DragQueryFileW(d, i, NULL, 0) + 1; wchar_t *p = malloc(k * sizeof *p); if (p) { DragQueryFileW(d, i, p, k); add(p); free(p); } }
        DragFinish(d); if (!BUSY) refresh(); return 0; }
    case WM_NOTIFY: {
        NMHDR *n = (NMHDR *)l;
        if (n->idFrom != IDC_LIST) break;
        if (n->code == LVN_GETEMPTYMARKUP) { NMLVEMPTYMARKUP *e = (NMLVEMPTYMARKUP *)l; e->dwFlags = EMF_CENTERED; wcscpy(e->szMarkup, L"Drop files or folders here to pack them, or drop a .bin to open it."); return TRUE; }
        if (n->code == LVN_ITEMCHANGED && !BUSY) EnableWindow(C(IDC_REMOVE), ListView_GetSelectedCount(LV) > 0);
        if (n->code == LVN_KEYDOWN && ((NMLVKEYDOWN *)l)->wVKey == VK_DELETE) PostMessageW(h, WM_COMMAND, IDC_REMOVE, 0);
        if (n->code == LVN_DELETEITEM) free((void *)((NMLISTVIEW *)l)->lParam);
        return 0; }
    case WM_COMMAND:
        if (LOWORD(w) == IDCANCEL) { if (BUSY) { InterlockedExchange(&BUSY->j.cancel, 1); SetWindowTextW(C(IDC_INFO), L"Stopping..."); } return 0; }
        if (BUSY) return 0;
        switch (LOWORD(w)) {
        case IDC_ADDFILES: pick(h, PICK_FILES, NULL, 0); refresh(); break;
        case IDC_ADDFOLDER: { wchar_t *p = calloc(PATHCH, sizeof *p); if (p && pick(h, PICK_FOLDER, p, PATHCH)) add(p); free(p); refresh(); break; }
        case IDC_REMOVE: { int i; while ((i = ListView_GetNextItem(LV, -1, LVNI_SELECTED)) >= 0) ListView_DeleteItem(LV, i); refresh(); break; }
        case IDC_CLEAR: ListView_DeleteAllItems(LV); refresh(); break;
        case IDC_PACK: begin_pack(); break;
        case IDC_OPENBIN: begin_open(NULL); break;
        }
        return 0;
    case WM_PROG: {
        static const wchar_t *ph[] = { L"Packing", L"Checking the new .bin", L"Opening", L"Unpacking" }; wchar_t t[100];
        if (!BUSY || BUSY->j.cancel) return 0;
        SendMessageW(BAR, PBM_SETPOS, (WPARAM)l, 0); swprintf(t, 100, L"%ls... %d%%", ph[w], (int)l / 10); SetWindowTextW(C(IDC_INFO), t);
        swprintf(t, 100, L"%d%% - BNIT", (int)l / 10); SetWindowTextW(h, t); return 0; }
    case WM_FINISHED: finished((Work *)l); return 0;
    case WM_CLOSE:
        if (BUSY) {
            if (!CLOSING && MessageBoxW(h, L"BNIT is still working. Stop and close?\n\nThe unfinished copy will be removed. Your originals are safe.", L"BNIT", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) return 0;
            if (BUSY) { CLOSING = TRUE; InterlockedExchange(&BUSY->j.cancel, 1); SetWindowTextW(C(IDC_INFO), L"Stopping..."); return 0; }
        }
        DestroyWindow(h); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE prev, PWSTR cmd, int nshow)
{
    (void)prev; (void)cmd; HI = hi;
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return 1;
    INITCOMMONCONTROLSEX ic = { sizeof ic, ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES }; InitCommonControlsEx(&ic);
    WNDCLASSEXW c = { .cbSize = sizeof c, .lpfnWndProc = proc, .hInstance = hi, .hIcon = LoadIconW(hi, MAKEINTRESOURCEW(1)), .hCursor = LoadCursorW(NULL, IDC_ARROW),
        .hbrBackground = GetSysColorBrush(COLOR_WINDOW), .lpszClassName = L"BNITWindow",
        .hIconSm = LoadImageW(hi, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0) };
    RegisterClassExW(&c);
    UINT dpi = GetDpiForSystem();
    HWND h = CreateWindowExW(0, L"BNITWindow", L"BNIT", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(640, (int)dpi, 96), MulDiv(460, (int)dpi, 96), NULL, NULL, hi, NULL);
    if (!h) return 1;
    /* "Open with BNIT", or files dropped on the .exe */
    int n = 0; wchar_t **a = CommandLineToArgvW(GetCommandLineW(), &n);
    for (int i = 1; a && i < n; i++) { wchar_t *f = bn_fullpath(a[i]); if (GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES) { DWORD k = GetFullPathNameW(a[i], 0, NULL, NULL); wchar_t *p = calloc(k + 1, sizeof *p); if (p) { GetFullPathNameW(a[i], k + 1, p, NULL); add(p); free(p); } } free(f); }
    LocalFree(a); refresh();
    ShowWindow(h, nshow); UpdateWindow(h);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) if (!IsDialogMessageW(h, &m)) { TranslateMessage(&m); DispatchMessageW(&m); }
    CoUninitialize();
    return 0;
}
