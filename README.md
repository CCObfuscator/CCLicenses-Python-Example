# CCLicenses example for Python

A Python program that only runs with a valid CCLicenses license.

Requires Python 3.10 or newer. The only dependency is `cryptography`, for Ed25519 signatures.

## Set it up

1. In the CCLicenses console, create an application and generate a license key to test with.
2. Open **Applications > Integration** and copy the values into [`config.py`](config.py): API address, application name, Owner ID and public key.
3. Run it and enter the test key:

```sh
pip install -r requirements.txt
python main.py
```

These values are not secret, but they must be **inside** the program. In a file that the customer
can edit, they could be replaced to point the program to a fake server.

> **Never put the seller key in this program.** It can create and delete licenses. It belongs only on your own server.

## What it does

- Signs every request with a key created for that session, and checks the signature of every answer with the public key of your application. A fake server cannot approve a license.
- Links the license to the computer with CC-HWID, explained below.
- Checks the license again every minute. A ban, a pause or the end of the license stops the program while it is running.
- Keeps working through short connection problems, but does not start without checking the license.
- Sends the hash of the program, so you can reject modified copies.

## CC-HWID: the hardware ID

A single identifier, such as the Windows machine GUID, changes when the system is reinstalled and is easy to edit.
[`hardware.py`](hardware.py) reads several independent parts instead: system board, motherboard, disks, memory, processor,
graphics card, network card and operating system.

- Each part is hashed together with the name of your application. Serial numbers never leave the computer.
- The server compares the parts. While at least 60% of their weight matches, it is the same computer: a new disk, more memory or a reinstalled system do not need a reset. Each accepted change is remembered and shown in the history of the license.
- Nothing is stored on the computer, so there is nothing to delete to look like a new one.
- It does not need administrator rights.

If you replace almost everything at once, reset the device from the console.

## Before you give it to customers

Python source code can be read and changed by anyone. Give customers the built program and not the `.py` files,
and remember that PyInstaller packs the code but does not hide it. For Python more than for any other language,
keep the important part of your program on your server.

## Program hash

1. Build the final file, the one you give to customers. If you protect or sign it, do that first.
2. Get its hash:

```sh
pip install pyinstaller
pyinstaller --onefile main.py
dist/main --hash
```

3. Paste it in **App settings > Program hash** and turn the check on. You can also choose the file there.

The hash covers the program built with PyInstaller, or `main.py` if you run it from source. Keep the hash of the previous version in the list until your customers have updated.
A modified program can lie about its own hash, so use this together with code protection.

## Certificate pinning (optional)

The answers are already signed, so a fake certificate is not enough to approve a license. Pinning adds
a second barrier: nobody can read the traffic by installing their own certificate. To get the value of a server:

```sh
openssl s_client -connect YOUR-LICENSES-HOST:443 -servername YOUR-LICENSES-HOST </dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

Add it to `TLS_PINS` together with a **backup pin**. Certificates are renewed often and their key can
change: with a single pin, every copy of your program would stop working that day.

## Files

| File | What it is |
|---|---|
| [`config.py`](config.py) | The values of your application |
| [`cclicenses.py`](cclicenses.py) | Client for the CCLicenses API |
| [`guard.py`](guard.py) | Signs in and checks again every minute |
| [`hardware.py`](hardware.py) | CC-HWID hardware ID |
| [`program_file.py`](program_file.py) | Program hash |
| [`main.py`](main.py) | The example program |

## Other examples

[C#](https://github.com/CCObfuscator/CCLicenses-CSharp-Example) · [WPF](https://github.com/CCObfuscator/CCLicenses-WPF-Example) · [VB.NET](https://github.com/CCObfuscator/CCLicenses-VBNet-Example) · [C++](https://github.com/CCObfuscator/CCLicenses-Cpp-Example) · [Rust](https://github.com/CCObfuscator/CCLicenses-Rust-Example) · [Go](https://github.com/CCObfuscator/CCLicenses-Go-Example) · [Java and Minecraft plugins](https://github.com/CCObfuscator/CCLicenses-Java-Example) · [JavaScript (Node.js)](https://github.com/CCObfuscator/CCLicenses-JavaScript-Example) · [TypeScript](https://github.com/CCObfuscator/CCLicenses-TypeScript-Example) · [React (Electron)](https://github.com/CCObfuscator/CCLicenses-React-Example) · [Vue (Electron)](https://github.com/CCObfuscator/CCLicenses-Vue-Example) · [Unity](https://github.com/CCObfuscator/CCLicenses-Unity-Example) · [PHP](https://github.com/CCObfuscator/CCLicenses-PHP-Example) · [Ruby](https://github.com/CCObfuscator/CCLicenses-Ruby-Example) · [Perl](https://github.com/CCObfuscator/CCLicenses-Perl-Example) · [Lua](https://github.com/CCObfuscator/CCLicenses-Lua-Example) · [Discord bot that needs a license](https://github.com/CCObfuscator/CCLicenses-DiscordBot-Example) · [Discord bot to sell and manage licenses](https://github.com/CCObfuscator/CCLicenses-SellerBot-Example)

## About

CCLicenses is part of **CCStudios**. We also make [CCObfuscator](https://ccobfuscator.com/), which protects Java, .NET, JavaScript and Windows programs.

License: [MIT](LICENSE). You can use this code in your own commercial programs.
