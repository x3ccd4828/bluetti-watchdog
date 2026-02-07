# Bluetti EL30V2 BLE Communication - ESP32 Project

## Project Overview

This is an **ESP32-based embedded Rust project** using **Embassy** (async runtime) that implements **encrypted Bluetooth Low Energy (BLE) communication** with a **Bluetti EL30V2 portable power station**. The project successfully establishes a secure connection, performs ECDH key exchange, and reads device telemetry data via encrypted MODBUS commands over BLE.

**Current Status:** ✅ **Reading works** | ❌ **Writing NOT tested yet**

---

## Architecture

### Technology Stack

- **Hardware:** ESP32 (Xtensa architecture)
- **Language:** Rust (no_std embedded)
- **Async Runtime:** Embassy-rs
- **BLE Stack:** trouble-host (Rust BLE stack)
- **BLE Controller:** esp-radio (ESP32 BLE radio driver)
- **Cryptography:**
  - ECDH: p256 v0.13 (NIST P-256 elliptic curve)
  - Symmetric: aes v0.8 (AES-128-CBC)
  - RNG: ESP32 hardware TRNG (esp_hal::rng::Rng)

### Key Files

```
bluetti-watchdog/
├── src/
│   ├── bin/
│   │   └── main.rs              (~1400 lines) - Main application, BLE scanning, connection, MODBUS
│   └── bluetti_encryption.rs    (~540 lines)  - Encryption protocol implementation
├── Cargo.toml                   - Dependencies and build config
├── build.rs                     - ESP32 build script
├── rust-toolchain.toml          - Rust toolchain (esp channel)
└── bluetti-bt-lib/              - Python reference implementation (submodule)
    └── bluetti_bt_lib/
        └── devices/
            └── el30v2.py        - Register definitions for EL30V2
```

---

## Bluetti Encryption Protocol

### Overview

Bluetti devices use a **custom encryption protocol** built on top of BLE GATT notifications and writes. The protocol uses:

1. **ECDH (Elliptic Curve Diffie-Hellman)** for key exchange
2. **AES-128-CBC** for symmetric encryption
3. **Challenge-response** authentication

### Protocol Phases

#### Phase 1: AES Bootstrap (Static Key)

Before ECDH, a **static AES key** is used for initial messages:

```
Key:     0x33, 0x39, 0x38, 0x63, 0x38, 0x61, 0x39, 0x38, 0x32, 0x34, 0x32, 0x30, 0x31, 0x35, 0x63, 0x31
IV:      0x5a, 0x34, 0x4c, 0x50, 0x5a, 0x58, 0x54, 0x4f, 0x59, 0x76, 0x41, 0x72, 0x4e, 0x76, 0x56, 0x58
```

This is **hardcoded** in all Bluetti devices. It's used to encrypt the ECDH key exchange messages.

#### Phase 2: ECDH Key Exchange (3-step handshake)

**Step 1: Device sends CHALLENGE**

```
Device → App: CHALLENGE message (plain or pre-key encrypted)
```

- Message structure: `[01 00 00 00 00 00 00]` (7 bytes)
- Message type: `0x01` = Challenge
- Contains device nonce (random data)

**Step 2: App sends CHALLENGE_ACCEPTED with public key**

```
App → Device: CHALLENGE_ACCEPTED + App's ECDH public key
```

- Message type: `0x02` = ChallengeAccepted
- Contains: App's P-256 public key (65 bytes, uncompressed format `04 || X || Y`)
- Encrypted with static AES key

**Step 3: Device sends PEER_PUBKEY**

```
Device → App: PEER_PUBKEY (encrypted with static key)
```

- Message type: `0x03` = PeerPubkey
- Contains: Device's P-256 public key (65 bytes)
- Encrypted with static AES key

**Step 4: App sends MY_PUBKEY**

```
App → Device: MY_PUBKEY (encrypted with static key)
```

- Message type: `0x04` = MyPubkey
- Confirmation of app's public key
- At this point, **both sides compute ECDH shared secret**

**Step 5: Device sends PUBKEY_ACCEPTED**

```
Device → App: PUBKEY_ACCEPTED (encrypted with static key)
```

- Message type: `0x05` = PubkeyAccepted
- Handshake complete!

#### Phase 3: Derive Session Key

After ECDH completes:

```rust
shared_secret = ECDH(app_private_key, device_public_key)
session_key = SHA256(shared_secret)[0..16]  // First 16 bytes of SHA-256
```

The session key is used for **all subsequent MODBUS communication**.

#### Phase 4: Encrypted MODBUS Communication

All MODBUS commands are now encrypted with the **session key**:

```
App → Device: AES-128-CBC(MODBUS_command, session_key, IV)
Device → App: AES-128-CBC(MODBUS_response, session_key, IV)
```

**Important:** The IV remains the **static IV** from Phase 1. Only the key changes to the session key.

### Message Structure

#### Pre-Key Exchange Messages (7 bytes)

```
[Type][00][00][00][00][00][00]
```

- Byte 0: Message type (0x01-0x05)
- Bytes 1-6: Zeros

#### Post-Key Exchange (Variable length)

```
[AES-Encrypted payload with PKCS#7 padding]
```

- Encrypted with session key
- Padding follows PKCS#7 standard (pad to 16-byte boundary)

### Security Notes

⚠️ **Known Issues:**

1. **Static AES key** is hardcoded - all Bluetti devices share it
2. **Static IV** is reused - not best practice (IV should be random per message)
3. **No mutual authentication** - device doesn't verify app identity
4. **No replay protection** - messages could theoretically be replayed

✅ **Good Practices:**

1. **ECDH key exchange** ensures unique session keys per connection
2. **Hardware TRNG** on ESP32 provides cryptographically secure random numbers
3. **P-256 curve** is industry standard and NIST approved

---

## BLE Connection Flow

### 1. Device Discovery (Scanning)

```rust
// Configure scanner
ScanConfig {
    active: true,           // Active scanning (send scan requests)
    interval: 100ms,        // Scan every 100ms
    window: 100ms,          // Listen for 100ms
    timeout: 30s,           // Stop after 30 seconds
}

// Look for Bluetti MAC address
const BLUETTI_MAC: [u8; 6] = [0x12, 0x18, 0x31, 0x74, 0x46, 0xA8];
```

**Device Name:** "EL30" (may vary)  
**Advertising Data:** Manufacturer-specific data, service UUIDs, etc.  
**Address Type:** `PUBLIC` or `RANDOM` (detected from scan results)

### 2. Connection Establishment

```rust
ConnectConfig {
    scan_config: filtered_scan,  // Only scan for target device
    connect_params: default,     // Use default timing
}

// 15-second timeout
embassy_time::with_timeout(Duration::from_secs(15), central.connect(&config))
```

**Connection Parameters:**

- Scan for device with filter list
- Attempt connection when found
- Timeout after 15 seconds if no connection

### 3. GATT Service Discovery

**Service UUID:** `0xFF00` (Custom Bluetti service)

**Characteristics:**

- **NOTIFY (0xFF01):** Device → App notifications (responses, async data)
- **WRITE (0xFF02):** App → Device commands

```rust
// Find service
let services = client.services_by_uuid(&Uuid::new_short(0xFF00)).await?;

// Find characteristics
let notify_char = client.characteristic_by_uuid(&service, &Uuid::new_short(0xFF01)).await?;
let write_char = client.characteristic_by_uuid(&service, &Uuid::new_short(0xFF02)).await?;
```

### 4. Subscribe to Notifications

```rust
let mut listener = client.subscribe(&notify_char, false).await?;

// Listen for notifications
while let Ok(notification) = listener.next().await {
    let data = notification.as_ref();  // &[u8]
    // Process notification...
}
```

### 5. Encryption Handshake

See **Bluetti Encryption Protocol** section above.

### 6. Send MODBUS Commands

#### MODBUS Command Structure

```
[Device_ID][Function][Register_Hi][Register_Lo][Count_Hi][Count_Lo][CRC_Lo][CRC_Hi]
```

**Example:** Read register 140 (DC Output Power)

```rust
let cmd = [
    0x01,        // Device ID (always 0x01)
    0x03,        // Function code (Read Holding Registers)
    0x00, 0x8C,  // Register 140 (0x008C)
    0x00, 0x01,  // Read 1 register
    0x44, 0x14   // CRC16-MODBUS
];
```

**Function:** `build_modbus_read_command(register, count)` generates this automatically.

#### MODBUS Response Structure

```
[Device_ID][Function][Byte_Count][Data...][CRC_Lo][CRC_Hi]
```

**Example Response:**

```
01 03 02 00 1F 78 45
^  ^  ^  ^^^^^ ^^^^
|  |  |    |     CRC
|  |  |    Data (0x001F = 31W)
|  |  Byte count (2 bytes)
|  Function (Read Holding Registers)
Device ID
```

**Function:** `parse_modbus_response(data)` extracts the data bytes and validates CRC.

### 7. Decrypt Response

```rust
let encrypted_response = notification.as_ref();
let decrypted = encryption.aes_decrypt(encrypted_response)?;
let data_bytes = parse_modbus_response(&decrypted)?;

// Parse data (big-endian)
let value = u16::from_be_bytes([data_bytes[0], data_bytes[1]]);
```

---

## MODBUS Registers (EL30V2)

### Status/Reading Registers

| Register | Name             | Type         | Scaling  | Description                 |
| -------- | ---------------- | ------------ | -------- | --------------------------- |
| 104      | TIME_REMAINING   | DecimalField | ÷4 × 167 | Runtime remaining (minutes) |
| 140      | DC_OUTPUT_POWER  | UInt         | 1:1      | DC output power (W)         |
| 142      | AC_OUTPUT_POWER  | UInt         | 1:1      | AC output power (W)         |
| 144      | DC_INPUT_POWER   | UInt         | 1:1      | Solar input power (W)       |
| 146      | AC_INPUT_POWER   | UInt         | 1:1      | AC input power (W)          |
| 1314     | AC_INPUT_VOLTAGE | Decimal      | ÷10      | AC input voltage (V)        |

### Control Registers (2xxx range)

| Register | Name                  | Type   | Values          | Description                |
| -------- | --------------------- | ------ | --------------- | -------------------------- |
| 2011     | CTRL_AC               | Switch | 0=off, 1=on     | AC output switch           |
| 2012     | CTRL_DC               | Switch | 0=off, 1=on     | DC output switch           |
| 2014     | CTRL_ECO_DC           | Switch | 0=off, 1=on     | ECO mode for DC            |
| 2015     | CTRL_ECO_TIME_MODE_DC | Select | Enum            | ECO time mode for DC       |
| 2016     | CTRL_ECO_MIN_POWER_DC | UInt   | Watts           | ECO min power threshold DC |
| 2017     | CTRL_ECO_AC           | Switch | 0=off, 1=on     | ECO mode for AC            |
| 2018     | CTRL_ECO_TIME_MODE_AC | Select | Enum            | ECO time mode for AC       |
| 2019     | CTRL_ECO_MIN_POWER_AC | UInt   | Watts           | ECO min power threshold AC |
| 2020     | CTRL_CHARGING_MODE    | Select | 0=std, 1=silent | Charging mode              |
| 2021     | CTRL_POWER_LIFTING    | Switch | 0=off, 1=on     | Power lifting mode         |

**Note:** Control registers can be **read** and **written**. Write functionality is implemented but **NOT TESTED** yet.

---

## Implementation Details

### Cryptography Implementation

#### ECDH Key Generation

```rust
use p256::{SecretKey, PublicKey, ecdh::EphemeralSecret};

// Generate ephemeral key pair
let mut rng = Esp32Rng::new();  // Hardware TRNG
let secret = EphemeralSecret::random(&mut rng);
let public_key = secret.public_key();

// Serialize public key (65 bytes: 0x04 || X || Y)
let public_key_bytes = public_key.to_sec1_bytes();
```

#### ECDH Shared Secret

```rust
// After receiving peer's public key
let peer_public = PublicKey::from_sec1_bytes(&peer_key_bytes)?;
let shared_secret = secret.diffie_hellman(&peer_public);

// Derive session key (SHA-256, first 16 bytes)
use sha2::{Sha256, Digest};
let hash = Sha256::digest(shared_secret.raw_secret_bytes());
let session_key = &hash[0..16];
```

#### AES-128-CBC Encryption

```rust
use aes::Aes128;
use cbc::{Encryptor, Decryptor};

// Encrypt
let cipher = Encryptor::<Aes128>::new(key.into(), iv.into());
let ciphertext = cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

// Decrypt
let cipher = Decryptor::<Aes128>::new(key.into(), iv.into());
let plaintext = cipher.decrypt_padded_vec_mut::<Pkcs7>(ciphertext)?;
```

### Hardware RNG (Critical for Security)

The ESP32 has a **True Random Number Generator (TRNG)** that produces cryptographically secure random numbers when the RF subsystem (BLE/WiFi) is active.

```rust
pub struct Esp32Rng {
    rng: esp_hal::rng::Rng,
}

impl rand_core::RngCore for Esp32Rng {
    fn next_u32(&mut self) -> u32 {
        self.rng.random()  // Hardware TRNG
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.rng.read(dest);  // Hardware entropy
    }
}
```

⚠️ **CRITICAL:** Do NOT use a PRNG for ECDH! The security depends on unpredictable random numbers.

### Panic Handler with LED

The panic handler turns on GPIO2 (built-in LED) and logs details:

```rust
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Log location and message
    log::error!("💥 PANIC at {}:{}", file, line);
    log::error!("💥 Message: {}", message);

    // Turn on GPIO2 LED
    critical_section::with(|cs| {
        if let Some(led) = PANIC_LED.borrow(cs).borrow_mut().as_mut() {
            led.set_high();
        }
    });

    loop {}  // Halt
}
```

---

## Building and Running

### Prerequisites

```bash
# Install Rust ESP toolchain
rustup toolchain install esp
rustup default esp

# Install espflash
cargo install espflash

# Install cargo-espflash (optional, for direct flashing)
cargo install cargo-espflash
```

### Build

```bash
cargo build --release
```

### Flash to ESP32

```bash
cargo run --release

# Or manually with espflash
espflash flash target/xtensa-esp32-none-elf/release/bluetti-watchdog --monitor
```

### Monitor Output

```bash
# Serial monitor (115200 baud)
espflash monitor
```

---

## What's Working

✅ **BLE Scanning** - Discovers all nearby BLE devices  
✅ **Device Filtering** - Identifies Bluetti by MAC address  
✅ **BLE Connection** - Connects to Bluetti device  
✅ **GATT Service Discovery** - Finds 0xFF00 service and characteristics  
✅ **Notification Subscription** - Receives device notifications  
✅ **ECDH Key Exchange** - Full 5-step handshake  
✅ **Session Key Derivation** - SHA-256 based key derivation  
✅ **AES-128-CBC Encryption/Decryption** - Symmetric crypto  
✅ **MODBUS Command Building** - Proper framing with CRC16  
✅ **MODBUS Response Parsing** - Validation and data extraction  
✅ **Reading All Registers** - All 16 registers from el30v2.py  
✅ **Hardware TRNG** - Cryptographically secure RNG  
✅ **Panic Handler** - LED indication and detailed logging  
✅ **Factory MAC Address** - Using ESP32's unique eFuse MAC for BLE

---

## What's NOT Tested Yet

❌ **Writing to Control Registers** - Code exists but not tested  
❌ **Switching AC/DC outputs** - Write command not verified  
❌ **Changing ECO settings** - Write command not verified  
❌ **Changing charging mode** - Write command not verified  
❌ **Long-term connection stability** - Only tested short sessions  
❌ **Multiple reconnections** - Connection cycling not tested  
❌ **Error recovery** - Partial handshake failures not tested  
❌ **Other Bluetti models** - Only tested with EL30V2

---

## How to Add Write Support (Next Steps)

### 1. Implement MODBUS Write Function

Add to `main.rs`:

```rust
/// Build MODBUS write command (function code 0x06: Write Single Register)
fn build_modbus_write_command(register: u16, value: u16) -> heapless::Vec<u8, 8> {
    let mut cmd = heapless::Vec::new();
    let _ = cmd.push(0x01); // Device ID
    let _ = cmd.push(0x06); // Function: Write Single Register
    let _ = cmd.extend_from_slice(&register.to_be_bytes()); // Register address
    let _ = cmd.extend_from_slice(&value.to_be_bytes()); // Value to write

    // Calculate and append CRC
    let crc = modbus_crc16(cmd.as_slice());
    let _ = cmd.extend_from_slice(&crc.to_le_bytes()); // CRC is little-endian

    cmd
}
```

### 2. Write Command Example

```rust
// Turn on AC output
log::warn!("Turning on AC output...");
let modbus_cmd = build_modbus_write_command(REG_CTRL_AC, 1);  // 1 = ON

// Encrypt and send
match encryption.encrypt_modbus_command(modbus_cmd.as_slice()) {
    Ok(encrypted_cmd) => {
        client.write_characteristic(write_char, encrypted_cmd.as_slice()).await?;

        // Wait for response
        if let Ok(notification) = listener.next().await {
            let decrypted = encryption.aes_decrypt(notification.as_ref())?;
            // Parse response to confirm write
            log::warn!("Write successful!");
        }
    }
    Err(e) => log::error!("Encryption failed: {}", e),
}
```

### 3. Test Plan for Writing

1. **Start with safe registers:** Try reading/writing ECO settings first (non-critical)
2. **Verify response:** MODBUS write response echoes back register + value
3. **Check device state:** Verify the setting actually changed on the device
4. **Test error handling:** Try invalid values, see how device responds
5. **Test AC/DC switching:** Turn outputs on/off (be careful with loads!)

⚠️ **WARNING:** Writing to control registers can physically affect the device. Test carefully!

---

## For AI Agents Taking Over

### Understanding the Codebase

1. **Start here:**
   - Read this document completely
   - Review `src/bluetti_encryption.rs` - understand encryption flow
   - Review `src/bin/main.rs` - understand main application flow

2. **Key functions to understand:**
   - `test_bluetti_encrypted_modbus()` - Main test function (line ~355)
   - `BluettiEncryption::handle_challenge()` - Phase 1 of handshake
   - `BluettiEncryption::handle_peer_pubkey()` - Phase 2 of handshake
   - `BluettiEncryption::handle_pubkey_accepted()` - Phase 3 of handshake
   - `build_modbus_read_command()` - MODBUS framing
   - `parse_modbus_response()` - MODBUS parsing

3. **Important constants:**
   - `BLUETTI_MAC` - Target device MAC (line 76)
   - `REG_*` constants - MODBUS register addresses (lines 79-100)
   - `STATIC_AES_KEY` and `STATIC_AES_IV` - in `bluetti_encryption.rs`

### Making Changes

#### To add support for another Bluetti model:

1. Check `bluetti-bt-lib/bluetti_bt_lib/devices/` for register definitions
2. Add new register constants in `main.rs`
3. Update reading code to include new registers
4. Test with the specific model

#### To modify encryption:

1. **DO NOT** change `STATIC_AES_KEY` or `STATIC_AES_IV` - these are protocol constants
2. Changes to ECDH are in `bluetti_encryption.rs`
3. Key derivation is in `handle_pubkey_accepted()` method
4. Test thoroughly - crypto bugs are subtle!

#### To improve reliability:

1. Add retry logic for handshake failures
2. Implement connection timeout handling
3. Add automatic reconnection
4. Buffer MODBUS commands during encryption handshake

#### To add new features:

1. **Periodic polling:** Read registers every N seconds
2. **State machine:** Track device state (on/off, charging, etc.)
3. **Logging to flash:** Store telemetry data
4. **WiFi reporting:** Send data to cloud/server
5. **MQTT publishing:** Real-time telemetry stream

### Testing Checklist

Before claiming something works:

- [ ] Code compiles without warnings
- [ ] Device connects successfully
- [ ] Handshake completes (all 5 steps)
- [ ] Data is readable and makes sense (e.g., power > 0 when load connected)
- [ ] Test with device under load (AC/DC outputs active)
- [ ] Test with device charging (solar or AC input)
- [ ] Test disconnection and reconnection
- [ ] For writes: Verify physical device state changes

### Common Issues

1. **"Connection failed"** - Device might only pair with official app first
2. **"Handshake timeout"** - Check message parsing, might be wrong message type
3. **"Decryption failed"** - Session key might not have been derived correctly
4. **"CRC mismatch"** - MODBUS frame corrupted, check encryption
5. **"Characteristic not found"** - Service discovery failed, increase timeout

### Debugging Tips

1. **Enable detailed logging:** Set `log::info!()` to see all message exchanges
2. **Hex dump everything:** Use `{:02X?}` format for byte arrays
3. **Check message types:** Look at first byte of decrypted messages
4. **Verify CRC:** Calculate separately and compare
5. **Test with Python code:** Use `bluetti-bt-lib` to verify device behavior

---

## Dependencies

### Core Dependencies

```toml
embassy-executor = { version = "0.7.0", features = ["task-arena-size-131072"] }
embassy-time = { version = "0.4.0", features = ["generic-queue-64"] }
embassy-sync = "0.6.1"
embassy-futures = "0.1.1"

trouble-host = "0.5.1"
esp-hal = { version = "1.0.0", features = ["esp32", "embassy"] }
esp-radio = { version = "1.0.0", features = ["esp32"] }
bt-hci = "0.6.0"
```

### Cryptography Dependencies

```toml
p256 = { version = "0.13", default-features = false, features = ["ecdh", "arithmetic"] }
aes = { version = "0.8", default-features = false }
cbc = { version = "0.1", default-features = false }
sha2 = { version = "0.10", default-features = false }
rand_core = { version = "0.6", default-features = false }
```

All crypto crates are `no_std` compatible and use no dynamic allocation.

---

## Reference Material

### Python Implementation

The reference implementation is in `bluetti-bt-lib/` (git submodule):

- **Device definitions:** `bluetti_bt_lib/devices/`
- **Encryption protocol:** `bluetti_bt_lib/bluetooth/bluetti_encryption.py`
- **MODBUS handling:** `bluetti_bt_lib/bluetooth/modbus.py`

### Useful Documentation

- **Embassy-rs:** https://embassy.dev/
- **trouble BLE:** https://github.com/embassy-rs/trouble
- **ESP32 HAL:** https://docs.esp-rs.org/esp-hal/
- **MODBUS Protocol:** https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf
- **NIST P-256:** https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf

### MODBUS Function Codes

- `0x03` - Read Holding Registers (what we use for reading)
- `0x06` - Write Single Register (for writing control registers)
- `0x10` - Write Multiple Registers (not used yet)

---

## License & Disclaimer

This is **reverse-engineered** protocol implementation. Use at your own risk.

⚠️ **DISCLAIMER:**

- Not affiliated with Bluetti
- No warranty provided
- Writing incorrect values could damage device
- Test thoroughly before deploying

---

## Contact & Collaboration

This project was developed iteratively with AI assistance. The encryption protocol was reverse-engineered from the Python `bluetti-bt-lib` implementation.

**For questions or improvements:**

1. Check the Python library first: https://github.com/patrick-5546/bluetti-bt-lib
2. Review Embassy examples: https://github.com/embassy-rs/embassy/tree/main/examples
3. Check ESP32 Rust docs: https://docs.esp-rs.org/

---

**Last Updated:** 2026-02-07  
**Project Status:** Reading functional, Writing not tested  
**Target Device:** Bluetti EL30V2 Portable Power Station  
**Hardware:** ESP32 (Xtensa, single-core configuration)
