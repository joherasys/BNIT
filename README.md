# BNIT

A small Windows app, written in plain C, that turns files and folders into one `.bin` file and back, with a passphrase if you want one. It also tells you what is really inside other `.bin` files, and opens the common types.

BNIT works offline and never changes or deletes your originals.

## Download

Get `BNIT.exe` from the [releases page](https://github.com/joherasys/BNIT/releases) and run it. There is nothing to install. It needs 64-bit Windows 10 or 11.

The app is not code-signed, so Windows may show a warning the first time you run it.

## Packing

1. Drop files or folders into the window.
2. Choose **Pack into one .bin**.
3. Tick **Lock it with a passphrase** if you want it locked.

BNIT reads the finished `.bin` back to check it before it says it is ready.

**If you forget the passphrase, nobody can open the file.** There is no recovery and no back door. Without a passphrase, anyone who has BNIT can open it.

## Opening

Drop a `.bin` into the window and choose **Open a .bin**. The result always goes into a new file or folder, so nothing is overwritten.

| What the .bin is | What BNIT does |
|---|---|
| Made by BNIT | Unpacks it, asking for the passphrase if it is locked |
| A `.gz`, `.tar` or `.tar.gz` | Unpacks it into a normal file or folder |
| Really a ZIP, 7z, RAR, PDF, Office file, picture, video, sound, database, text or `.iso` | Makes a copy with the right ending, so its own program can open it |
| A raw CD image | Converts the data part to `.iso` |
| Locked with `openssl enc` (AES in CBC mode) | Unlocks it with the passphrase, and unpacks it too if a `.gz`, `.tar` or `.tar.gz` is inside |
| A program, device software, a disk copy, or a file locked by something else | Tells you what it looks like, and stops there |

A `.bin` can hold anything, so no app can open them all. A key is not enough either: the app also has to know how the file was locked.

OpenSSL files work with SHA-256 key derivation (PBKDF2 with 10,000, 100,000 or 600,000 rounds, or the old method) and the old MD5 method. These files have no damage check of their own, so look the result over. A `.gz` inside does have one, and BNIT uses it.

From a `.tar`, links and device entries are left out, and names Windows doesn't allow are changed slightly. BNIT tells you how many. If an archive can't be unpacked, you get the archive itself and the reason.

## Security

- AES-256-GCM, with the key made from your passphrase by PBKDF2-HMAC-SHA512 (600,000 rounds). All of it comes from Windows' own cryptography library.
- File names, sizes and folder structure are hidden when a file is locked. Its total size is not.
- A changed, cut-short or damaged `.bin` is refused, and nothing half-opened is kept.
- Names inside a `.bin` can't place files outside the new folder.
- Windows' "came from the internet" mark is passed on to what comes out.
- BNIT has not been reviewed by an independent security expert.

The format is described in [FORMAT.md](FORMAT.md).

## Limits

- Shortcut-style links (symbolic links and junctions) are left out, and BNIT tells you how many.
- Dates changed are kept. Permissions and hidden or read-only settings are not.
- BNIT does not compress, so a `.bin` is about as big as what went in.
- A file that is open for writing in another program can't be packed until you close it.
- FAT32 drives can't hold a `.bin` over 4 GB.

## Build

You need 64-bit Windows 10 or 11 and [llvm-mingw](https://github.com/mstorsjo/llvm-mingw/releases). `build.bat` uses the compiler on your PATH, or one unpacked in `%USERPROFILE%\c-tools`.

    build.bat          builds BNIT.exe
    build.bat test     builds and runs the engine tests (several minutes)

`test.exe big` also packs and opens a 5 GB file, and needs about 15 GB of free space.

## Licence

MIT. See [LICENSE](LICENSE).
