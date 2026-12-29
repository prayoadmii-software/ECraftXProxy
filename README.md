# **ECraftXProxy**

*(Pronounce: E Craft X Proxy)*

## **What Is This?**

**This Is A Simple Rust Software That Turn Eaglercraft's WebSocket Connection Into Normal Minecraft: Java Edition TCP Connection**

> [!WARNING]
> **This Is Not A Tool To Help Users Pirate The Minecraft Client This Software NEVER Modify Server Authentication This Software Just Changes How Frames (And A Few Packets) Are Encoded In The Minecraft Protocol To Make It Compatible With Browsers And Extend Its Capabilities**

## **Are My Server Need To Be In Offline-Mode For This Software To Work?**

**No! You Don't Need To Put Your Server Into Offline Mode To Make Eaglercraft Players Able To Join As [Some Eaglercraft Client](https://incariclient.org/) Allow Microsoft Login Normally**

## **Features**

- **HAProxy Protocol - Allow Your Server To Get Real Players IP Even The Proxy Run In The Same Machine [This May Help You Set That Up](https://playit.gg/support/proxy-protocol-velocity/)**
- **Cloudflare Tunnel Support - Allow The Proxy To Know Player IP Even The Proxy Sit Behind Cloudflare Tunnel *(Only Support CF-Connecting-IP At This Time)***
- **Eaglercraft Players Skin Loading (Doesn't Sync With Vanilla Players Skin)**
- **Eaglercraft Voice Chat Support (Don't Count With SimpleVoiceChat Mod Eaglercraft Use Different Voice Chat System)**
- **Run As Systemd Service - You Can Setup And Run This As Systemd Config**

## **Setting Proxy Up**

1. **See The [Latest Release](https://github.com/prayoadmii-software/ECraftXProxy/releases/latest) And Download The Proxy (We Only Provide Linux amd64 Build To See Other Build Please Go To Actions Tab Or Build From Source)**
2. **Make Sure Proxy Can Be Run (run `chmod +x exraftxproxy`)**
3. **Create Config File With `./ecraftxproxy init` (You Need To Add `--force` If You Have An Old Config If Not Please Merge Them By Glide In Each Release Note)**
4. **Change The Config To Fit Your Server Setup**
5. **Start The Proxy With `./ecraftxproxy -c config.toml` (Same Command Also Used To Create Systemd Config But Please Use Full Path At That Time Like `/opt/ecraftxproxy/ecraftxproxy -c /opt/ecraftxproxy/config.toml`)**
6. **Enjoy! Now Eaglercraft Players Can Join!**

## **Coming Soon**

- **Paper Plugin (So You Don't Need To Force Your Entire Server To Have HAProxy Enabled Just To Get Eaglercraft Player IP)**

## **Building**

**Building The Proxy Locally You Need To Have Rust And Cargo (No Rust Install Tutorial Here Sorry!)**

**Build Command (You May Wish To Run `cargo clean` First For Full Build)**

**See `devtools/build-cross-compilation.txt` If You're On Linux x86_64 And Want To Build For Windows/Linux aarch64**

```sh
cargo build --release
```

**Output File Should Be In `target/release`**

---

## **Special Thanks**

- **[lax1dude/eaglerxserver](https://github.com/lax1dude/eaglerxserver) - Core Works Of This Proxy Count Skin And Voice Chat Support**
- **[playit-cloud/playit-agent](https://github.com/playit-cloud/playit-agent) - HAProxy Headers Support**

---

**Most Scripts In This Project Are Written By AI But README Are Written By Real Human**