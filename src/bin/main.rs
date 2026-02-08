#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

use bt_hci::controller::ExternalController;
use bt_hci::param::{AddrKind, BdAddr, LeAdvEventKind, LeAdvReportsIter};
use core::cell::RefCell;
use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::clock::CpuClock;
use esp_hal::efuse::Efuse;
use esp_hal::timer::timg::TimerGroup;
use esp_radio::ble::controller::BleConnector;
use heapless::{FnvIndexMap, String, Vec};
use log::info;
use trouble_host::prelude::*;

use bluetti_encryption::{BluettiEncryption, Message, MessageType};

// Only needed for the disabled connection code
#[allow(unused_imports)]
use bt_hci::controller::{ControllerCmdAsync, ControllerCmdSync};

// Global panic LED - set in main, accessed in panic handler
static PANIC_LED: Mutex<CriticalSectionRawMutex, RefCell<Option<esp_hal::gpio::Output>>> =
    Mutex::new(RefCell::new(None));

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Try to turn on panic LED
    critical_section::with(|cs| {
        if let Some(led) = PANIC_LED.borrow(cs).borrow_mut().as_mut() {
            led.set_high();
        }
    });

    // Log panic information (will appear in serial output)
    log::error!("🚨 PANIC OCCURRED!");

    if let Some(location) = info.location() {
        log::error!(
            "  📍 Location: {}:{}:{}",
            location.file(),
            location.line(),
            location.column()
        );
    }

    // In no_std, message() returns PanicMessage, not Option
    let message = info.message();
    log::error!("  💬 Message: {}", message);

    log::error!("💀 System halted.");
    log::error!("💡 GPIO2 LED should be ON (if hardware is functional).");

    // Infinite loop to halt execution
    loop {}
}

extern crate alloc;

const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 1;
const MAX_DEVICES: usize = 64;
const MAX_EVENT_TYPES: usize = 5; // LeAdvEventKind has 5 variants: AdvInd, AdvDirectInd, AdvScanInd, AdvNonconnInd, ScanRsp

// Bluetti device MAC address
const BLUETTI_MAC: [u8; 6] = [0x12, 0x18, 0x31, 0x74, 0x46, 0xA8];

// MODBUS register addresses for EL30V2
// Bluetti EL30V2 MODBUS Registers
// Based on bluetti-bt-lib/bluetti_bt_lib/devices/el30v2.py

// Status/Reading Registers
const REG_TIME_REMAINING: u16 = 104; // Time remaining (minutes, scale: 4, multiplier: 167)
const REG_DC_OUTPUT_POWER: u16 = 140; // DC Output Power (W)
const REG_AC_OUTPUT_POWER: u16 = 142; // AC Output Power (W)
const REG_DC_INPUT_POWER: u16 = 144; // DC Input Power / Solar (W)
const REG_AC_INPUT_POWER: u16 = 146; // AC Input Power (W)
const REG_AC_INPUT_VOLTAGE: u16 = 1314; // AC Input Voltage (V, divide by 10)

// Control Registers (2xxx range)
const REG_CTRL_AC: u16 = 2011; // AC output switch (0=off, 1=on)
const REG_CTRL_DC: u16 = 2012; // DC output switch (0=off, 1=on)
const REG_CTRL_ECO_DC: u16 = 2014; // ECO mode for DC (0=off, 1=on)
const REG_CTRL_ECO_TIME_MODE_DC: u16 = 2015; // ECO time mode for DC
const REG_CTRL_ECO_MIN_POWER_DC: u16 = 2016; // ECO minimum power threshold for DC (W)
const REG_CTRL_ECO_AC: u16 = 2017; // ECO mode for AC (0=off, 1=on)
const REG_CTRL_ECO_TIME_MODE_AC: u16 = 2018; // ECO time mode for AC
const REG_CTRL_ECO_MIN_POWER_AC: u16 = 2019; // ECO minimum power threshold for AC (W)
const REG_CTRL_CHARGING_MODE: u16 = 2020; // Charging mode (0=standard, 1=silent)
const REG_CTRL_POWER_LIFTING: u16 = 2021; // Power lifting mode (0=off, 1=on)

pub struct Esp32Rng {
    rng: esp_hal::rng::Rng,
}

impl Default for Esp32Rng {
    fn default() -> Self {
        Self::new()
    }
}

impl Esp32Rng {
    pub fn new() -> Self {
        Self {
            rng: esp_hal::rng::Rng::new(),
        }
    }
}

impl rand_core::TryRng for Esp32Rng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.rng.random())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let high = self.try_next_u32()? as u64;
        let low = self.try_next_u32()? as u64;
        Ok((high << 32) | low)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.rng.read(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Esp32Rng {}

/// Calculate MODBUS CRC16
fn modbus_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;

    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if crc & 0x0001 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }

    crc
}

/// Build a MODBUS read registers command
fn build_modbus_read_command(start_addr: u16, quantity: u16) -> Vec<u8, 32> {
    let mut cmd = Vec::new();
    let _ = cmd.push(0x01); // Device address
    let _ = cmd.push(0x03); // Function code: Read Holding Registers
    let _ = cmd.extend_from_slice(&start_addr.to_be_bytes());
    let _ = cmd.extend_from_slice(&quantity.to_be_bytes());

    // Calculate and append CRC (little-endian)
    let crc = modbus_crc16(&cmd);
    let _ = cmd.extend_from_slice(&crc.to_le_bytes());

    cmd
}

/// Parse a MODBUS response
fn parse_modbus_response(response: &[u8]) -> Result<&[u8], &'static str> {
    if response.len() < 5 {
        return Err("Response too short");
    }

    // Check device address
    if response[0] != 0x01 {
        return Err("Invalid device address");
    }

    // Check function code (0x03 = read, 0x83 = error)
    if response[1] == 0x83 {
        return Err("MODBUS exception");
    }
    if response[1] != 0x03 {
        return Err("Invalid function code");
    }

    let byte_count = response[2] as usize;
    if response.len() < 3 + byte_count + 2 {
        return Err("Incomplete response");
    }

    // Verify CRC
    let data_len = 3 + byte_count;
    let crc_received = u16::from_le_bytes([response[data_len], response[data_len + 1]]);
    let crc_calculated = modbus_crc16(&response[..data_len]);

    if crc_received != crc_calculated {
        return Err("CRC mismatch");
    }

    // Return just the data bytes
    Ok(&response[3..3 + byte_count])
}

// Compile-time validation that we have the correct count
const fn validate_event_kind_count() -> usize {
    // List all variants explicitly - if a new variant is added, this will cause a compile error
    // when the match becomes non-exhaustive
    let _: fn(LeAdvEventKind) -> u8 = |kind| match kind {
        LeAdvEventKind::AdvInd => 0,
        LeAdvEventKind::AdvDirectInd => 1,
        LeAdvEventKind::AdvScanInd => 2,
        LeAdvEventKind::AdvNonconnInd => 3,
        LeAdvEventKind::ScanRsp => 4,
    };
    5 // Return the count
}

const _: () = assert!(
    MAX_EVENT_TYPES == validate_event_kind_count(),
    "MAX_EVENT_TYPES doesn't match actual LeAdvEventKind variant count"
);

// Device tracking structure
#[derive(Clone)]
struct DeviceInfo {
    addr: BdAddr,
    addr_kind: AddrKind,
    name: Option<String<32>>,
    flags: Option<u8>,
    tx_power: Option<i8>,
    service_uuids_16: Vec<u16, 8>,
    manufacturer_id: Option<u16>,
    appearance: Option<u16>,
    rssi: i8,
    last_seen: Instant,
    events_seen: Vec<LeAdvEventKind, MAX_EVENT_TYPES>,
}

// Parsed advertising data
#[derive(Default)]
struct AdvertisingData<'a> {
    name: Option<&'a str>,
    flags: Option<u8>,
    tx_power: Option<i8>,
    service_uuids_16: heapless::Vec<u16, 8>,
    manufacturer_id: Option<u16>,
    appearance: Option<u16>,
}

// Global device map
static DEVICES: Mutex<
    CriticalSectionRawMutex,
    RefCell<FnvIndexMap<BdAddr, DeviceInfo, MAX_DEVICES>>,
> = Mutex::new(RefCell::new(FnvIndexMap::new()));

// Store detected Bluetti device info for connection
static BLUETTI_ADDR_KIND: Mutex<CriticalSectionRawMutex, RefCell<Option<AddrKind>>> =
    Mutex::new(RefCell::new(None));

// Flag to indicate if Bluetti device is currently connected (stops device printing)
static BLUETTI_CONNECTED: Mutex<CriticalSectionRawMutex, RefCell<bool>> =
    Mutex::new(RefCell::new(false));

// This creates a default app-descriptor required by the esp-idf bootloader.
// For more information see: <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/app_image_format.html#application-description>
esp_bootloader_esp_idf::esp_app_desc!();

#[allow(
    clippy::large_stack_frames,
    reason = "it's not unusual to allocate larger buffers etc. in main"
)]
#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    // generator version: 1.2.0

    esp_println::logger::init_logger_from_env();

    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    // Initialize panic LED (GPIO2)
    use esp_hal::gpio::{Output, OutputConfig};
    let panic_led = Output::new(
        peripherals.GPIO2,
        esp_hal::gpio::Level::Low,
        OutputConfig::default(),
    );
    critical_section::with(|cs| {
        *PANIC_LED.borrow(cs).borrow_mut() = Some(panic_led);
    });
    info!("💡 Panic LED initialized on GPIO2");

    info!("Starting BLE Scanner...");

    // Spawn the device printer task
    spawner.spawn(device_printer_task()).ok();

    info!("📱 Note: Bluetti device connection disabled in this version");
    info!("📱 Reason: Connection requires GATT client which needs different architecture");
    info!("📱 Current scanner shows all devices including Bluetti with full advertising data");

    let radio_init = esp_radio::init().expect("Failed to initialize Wi-Fi/BLE controller");
    let transport = BleConnector::new(&radio_init, peripherals.BT, Default::default()).unwrap();
    let ble_controller: ExternalController<_, 20> = ExternalController::new(transport);

    // Use ESP32's unique MAC address from eFuse for BLE
    // The MAC is factory-burned and unique to each chip
    let mac = Efuse::mac_address();
    info!("📟 ESP32 MAC address: {:02X?}", mac);

    // Use MAC as BLE public address (standard practice)
    // Note: trouble_host::Address only has random() constructor, so we construct manually
    let address = Address {
        kind: AddrKind::PUBLIC,
        addr: BdAddr::new(mac),
    };
    info!("🔷 BLE address (PUBLIC): {}", address);

    let mut resources: HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let stack = trouble_host::new(ble_controller, &mut resources).set_random_address(address);

    let Host {
        central,
        mut runner,
        ..
    } = stack.build();

    let printer = Printer;
    let mut scanner = Scanner::new(central);

    let _ = join(runner.run_with_handler(&printer), async {
        let config = ScanConfig::<'_> {
            active: true,
            phys: PhySet::M1,
            interval: Duration::from_secs(1),
            window: Duration::from_secs(1),
            ..Default::default()
        };

        let mut _session = scanner.scan(&config).await.unwrap();
        info!("Scanning for BLE devices...");

        // Wait for Bluetti device to be detected
        info!("🔍 Waiting for Bluetti device to appear in scan...");
        loop {
            Timer::after(Duration::from_millis(500)).await;

            let addr_kind = critical_section::with(|cs| *BLUETTI_ADDR_KIND.borrow(cs).borrow());

            if addr_kind.is_some() {
                log::warn!("🎯 Bluetti device detected! Attempting MODBUS test...");

                // Mark as connected (stops device printing)
                critical_section::with(|cs| {
                    *BLUETTI_CONNECTED.borrow(cs).borrow_mut() = true;
                });

                drop(_session); // Stop scanning
                break;
            }
        }

        // Get the detected address type
        let bluetti_addr_kind =
            critical_section::with(|cs| BLUETTI_ADDR_KIND.borrow(cs).borrow().unwrap());

        // Test encrypted MODBUS connection
        log::warn!("🔐 Testing encrypted MODBUS connection...");
        match test_bluetti_encrypted_modbus(scanner.into_inner(), bluetti_addr_kind, &stack).await {
            Ok(true) => {
                log::warn!("✅ SUCCESS! Device communication working!");
            }
            Ok(false) => {
                log::error!("❌ Communication failed or timed out");
            }
            Err(e) => {
                log::error!("❌ Connection/test failed: {:?}", e);
            }
        }

        log::warn!("Test complete. Restarting in 5 seconds...");
        Timer::after(Duration::from_secs(5)).await;

        // Infinite loop to keep task alive
        loop {
            Timer::after(Duration::from_secs(60)).await;
        }
    })
    .await;

    unreachable!()
}

// Test encrypted MODBUS communication with Bluetti device
#[allow(clippy::large_stack_frames)]
#[allow(clippy::redundant_pattern_matching)]
async fn test_bluetti_encrypted_modbus<'a, C: Controller, P: PacketPool>(
    mut central: Central<'a, C, P>,
    addr_kind: AddrKind,
    stack: &'a Stack<'a, C, P>,
) -> Result<bool, BleHostError<C::Error>> {
    log::warn!("📡 Step 1: Connecting to Bluetti device...");

    let bluetti_addr = BdAddr::new(BLUETTI_MAC);

    let addr_type_str = match addr_kind {
        AddrKind::PUBLIC => "PUBLIC",
        AddrKind::RANDOM => "RANDOM",
        _ => "UNKNOWN",
    };
    log::warn!("   Using address type from scan: {}", addr_type_str);

    let filter_list = [(addr_kind, &bluetti_addr)];

    let scan_config = ScanConfig {
        active: true,
        filter_accept_list: &filter_list,
        phys: PhySet::M1,
        interval: Duration::from_millis(100),
        window: Duration::from_millis(100),
        timeout: Duration::from_secs(10),
    };

    let config = ConnectConfig {
        scan_config,
        connect_params: ConnectParams::default(),
    };

    log::warn!("   Attempting connection (15 second timeout)...");
    let result =
        embassy_time::with_timeout(Duration::from_secs(15), central.connect(&config)).await;

    match result {
        Ok(Ok(conn)) => {
            log::warn!("✅ Step 2: Connected successfully!");

            // Create GATT client
            log::warn!("📱 Step 3: Creating GATT client...");
            let client = match GattClient::<C, P, 10>::new(stack, &conn).await {
                Ok(c) => c,
                Err(e) => {
                    log::error!("❌ Failed to create GATT client: {:?}", e);
                    return Ok(false);
                }
            };

            // IMPORTANT: Spawn the GATT client task to handle responses
            // Without this, all GATT operations will hang!
            log::warn!("🔧 Starting GATT client background task...");

            // We'll run service discovery and the client task concurrently
            let discovery_task = async {
                log::warn!("🔍 Step 4: Discovering all services...");
                // Try to discover services with common UUIDs
                let common_uuids = [
                    (Uuid::new_short(0xFF00), "Custom Bluetti (0xFF00)"), // Try Bluetti first!
                ];

                let mut all_services = heapless::Vec::<_, 20>::new();
                for (uuid, name) in &common_uuids {
                    log::info!("   Trying {} service...", name);
                    match embassy_time::with_timeout(
                        Duration::from_secs(5),
                        client.services_by_uuid(uuid),
                    )
                    .await
                    {
                        Ok(Ok(services)) if !services.is_empty() => {
                            log::warn!("   Found {} service", name);
                            for svc in services {
                                let _ = all_services.push(svc);
                            }
                        }
                        Ok(Ok(_)) => {
                            log::info!("   {} service not present", name);
                        }
                        Ok(Err(e)) => {
                            log::warn!("   Error discovering {}: {:?}", name, e);
                        }
                        Err(_) => {
                            log::warn!("   Timeout discovering {}", name);
                        }
                    }
                }

                log::warn!("   Total services discovered: {}", all_services.len());

                // Now try to find the NOTIFY characteristic in each service
                log::warn!("🔔 Step 5: Searching for NOTIFY characteristic (0xFF01)...");
                let mut notify_char = None;

                for (i, service) in all_services.iter().enumerate() {
                    log::info!(
                        "   Searching service #{} for NOTIFY characteristic...",
                        i + 1
                    );
                    match client
                        .characteristic_by_uuid::<&'static [u8]>(service, &Uuid::new_short(0xFF01))
                        .await
                    {
                        Ok(c) => {
                            log::warn!("   ✅ Found NOTIFY characteristic in service #{}!", i + 1);
                            notify_char = Some(c);
                            break;
                        }
                        Err(e) => {
                            log::info!(
                                "   Service #{} doesn't contain NOTIFY characteristic (error: {:?})",
                                i + 1,
                                e
                            );
                        }
                    }
                }

                log::warn!("🔔 Step 5: Searching for WRITE characteristic (0xFF02)...");
                let mut write_char = None;
                for (i, service) in all_services.iter().enumerate() {
                    log::info!(
                        "   Searching service #{} for WRITE characteristic...",
                        i + 1
                    );
                    match client
                        .characteristic_by_uuid::<&'static [u8]>(service, &Uuid::new_short(0xFF02))
                        .await
                    {
                        Ok(c) => {
                            log::warn!("   ✅ Found WRITE characteristic in service #{}!", i + 1);
                            write_char = Some(c);
                            break;
                        }
                        Err(e) => {
                            log::info!(
                                "   Service #{} doesn't contain WRITE characteristic (error: {:?})",
                                i + 1,
                                e
                            );
                        }
                    }
                }

                (notify_char, write_char)
            };

            // PART 2: Subscribe and perform encryption handshake
            // This must also run alongside client.task()!
            let subscribe_and_wait = async {
                // First complete discovery
                let (notify_char_opt, write_char_opt) = discovery_task.await;

                let notify_char = match notify_char_opt {
                    Some(c) => c,
                    None => {
                        log::error!("❌ NOTIFY characteristic not found");
                        return false;
                    }
                };

                let write_handle = match write_char_opt {
                    Some(c) => c,
                    None => {
                        log::error!("❌ WRITE characteristic not found");
                        return false;
                    }
                };

                // SAFETY: Characteristic<T> is repr(transparent) over handle+option+PhantomData
                // The type parameter is only used for static typing, not runtime representation
                // We need u8 type to satisfy write_characteristic API
                let write_char_helper: &trouble_host::prelude::Characteristic<u8> =
                    unsafe { core::mem::transmute(&write_handle) };

                log::warn!("📝 Step 6: Subscribing to notifications...");
                let mut listener = match client.subscribe(&notify_char, false).await {
                    Ok(l) => {
                        log::warn!("   ✅ Subscribed to notifications!");
                        l
                    }
                    Err(e) => {
                        log::error!("❌ Failed to subscribe: {:?}", e);
                        return false;
                    }
                };

                log::warn!("🔐 Step 7: Starting encryption handshake...");
                let mut encryption = BluettiEncryption::new();
                let mut handshake_complete = false;

                // Phase 1: Wait for CHALLENGE
                log::warn!("   Phase 1: Waiting for CHALLENGE from device...");
                for _ in 0..30 {
                    if let Ok(notification) =
                        embassy_time::with_timeout(Duration::from_secs(1), listener.next()).await
                    {
                        let data = notification.as_ref();
                        log::warn!(
                            "   📩 Received {} bytes: {:02X?}",
                            data.len(),
                            &data[..data.len().min(16)]
                        );

                        let message = Message::new(data);
                        if message.is_pre_key_exchange() {
                            match message.message_type() {
                                Some(MessageType::Challenge) => {
                                    log::warn!("   ✅ CHALLENGE received!");

                                    // Generate response
                                    match encryption.handle_challenge(&message) {
                                        Ok(response) => {
                                            log::warn!("   📤 Sending CHALLENGE_ACCEPTED...");
                                            match client
                                                .write_characteristic(
                                                    write_char_helper,
                                                    response.as_slice(),
                                                )
                                                .await
                                            {
                                                Ok(_) => {
                                                    log::warn!("   ✅ CHALLENGE_ACCEPTED sent!")
                                                }
                                                Err(e) => {
                                                    log::error!("   ❌ Failed to write: {:?}", e);
                                                    return false;
                                                }
                                            }
                                            break;
                                        }
                                        Err(e) => {
                                            log::error!("   ❌ Failed to handle challenge: {}", e);
                                            return false;
                                        }
                                    }
                                }
                                _ => {
                                    log::warn!(
                                        "   Unexpected message type: {:?}",
                                        message.message_type()
                                    );
                                }
                            }
                        }
                    }
                }

                // Phase 2: Wait for PEER_PUBKEY
                log::warn!("   Phase 2: Waiting for PEER_PUBKEY...");
                for _ in 0..30 {
                    if let Ok(notification) =
                        embassy_time::with_timeout(Duration::from_secs(1), listener.next()).await
                    {
                        let data = notification.as_ref();
                        log::warn!("   📩 Received {} bytes", data.len());

                        // Device sends encrypted data, need to decrypt first
                        match encryption.aes_decrypt(data) {
                            Ok(decrypted) => {
                                let message = Message::new(&decrypted);
                                match message.message_type() {
                                    Some(MessageType::PeerPubkey) => {
                                        log::warn!("   ✅ PEER_PUBKEY received!");

                                        // Generate and send our pubkey
                                        let mut rng = Esp32Rng::new();
                                        match encryption.handle_peer_pubkey(&message, &mut rng) {
                                            Ok(response) => {
                                                log::warn!("   📤 Sending MY_PUBKEY...");
                                                match client
                                                    .write_characteristic(
                                                        write_char_helper,
                                                        response.as_slice(),
                                                    )
                                                    .await
                                                {
                                                    Ok(_) => {
                                                        log::warn!("   ✅ MY_PUBKEY sent!");
                                                        break;
                                                    }
                                                    Err(e) => {
                                                        log::error!(
                                                            "   ❌ Failed to write: {:?}",
                                                            e
                                                        );
                                                        return false;
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                log::error!(
                                                    "   ❌ Failed to handle peer pubkey: {}",
                                                    e
                                                );
                                                return false;
                                            }
                                        }
                                    }
                                    _ => {
                                        log::warn!(
                                            "   Not PEER_PUBKEY, got: {:?}",
                                            message.message_type()
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                log::warn!("   Decryption failed: {}, trying as plain...", e);
                                let message = Message::new(data);
                                if let Some(MessageType::PeerPubkey) = message.message_type() {
                                    log::warn!("   ✅ PEER_PUBKEY received (plain)!");
                                    let mut rng = Esp32Rng::new();
                                    match encryption.handle_peer_pubkey(&message, &mut rng) {
                                        Ok(response) => {
                                            log::warn!("   📤 Sending MY_PUBKEY...");
                                            match client
                                                .write_characteristic(
                                                    write_char_helper,
                                                    response.as_slice(),
                                                )
                                                .await
                                            {
                                                Ok(_) => {
                                                    log::warn!("   ✅ MY_PUBKEY sent!");
                                                    break;
                                                }
                                                Err(e) => {
                                                    log::error!("   ❌ Failed to write: {:?}", e);
                                                    return false;
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            log::error!(
                                                "   ❌ Failed to handle peer pubkey: {}",
                                                e
                                            );
                                            return false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Phase 3: Wait for PUBKEY_ACCEPTED
                log::warn!("   Phase 3: Waiting for PUBKEY_ACCEPTED...");
                for _ in 0..30 {
                    if let Ok(notification) =
                        embassy_time::with_timeout(Duration::from_secs(1), listener.next()).await
                    {
                        let data = notification.as_ref();
                        log::warn!("   📩 Received {} bytes", data.len());

                        // Try decrypting
                        match encryption.aes_decrypt(data) {
                            Ok(decrypted) => {
                                let message = Message::new(&decrypted);
                                match message.message_type() {
                                    Some(MessageType::PubkeyAccepted) => {
                                        log::warn!("   ✅ PUBKEY_ACCEPTED received!");

                                        match encryption.handle_pubkey_accepted(&message) {
                                            Ok(_) => {
                                                log::warn!("   🎉 Encryption handshake complete!");
                                                handshake_complete = true;
                                                break;
                                            }
                                            Err(e) => {
                                                log::error!("   ❌ Failed to finalize: {}", e);
                                                return false;
                                            }
                                        }
                                    }
                                    _ => {
                                        log::warn!(
                                            "   Not PUBKEY_ACCEPTED, got: {:?}",
                                            message.message_type()
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                log::warn!("   Decryption failed: {}", e);
                            }
                        }
                    }
                }

                if !handshake_complete {
                    log::error!("   ❌ Handshake timed out!");
                    return false;
                }

                log::warn!("🔐 Encryption ready! Can now send encrypted MODBUS commands.");
                log::warn!("");
                log::warn!("📊 Step 8: Reading device data...");

                // Read time remaining
                log::warn!("   Reading time remaining...");
                let modbus_cmd = build_modbus_read_command(REG_TIME_REMAINING, 1);
                log::info!("   MODBUS command: {:02X?}", modbus_cmd.as_slice());

                // Encrypt the MODBUS command
                match encryption.encrypt_modbus_command(modbus_cmd.as_slice()) {
                    Ok(encrypted_cmd) => {
                        log::info!("   Encrypted: {} bytes", encrypted_cmd.len());

                        // Send encrypted command
                        match client
                            .write_characteristic(write_char_helper, encrypted_cmd.as_slice())
                            .await
                        {
                            Ok(_) => {
                                log::warn!("   ✅ Command sent!");

                                // Wait for response (30 seconds max)
                                for i in 0..30 {
                                    match embassy_time::with_timeout(
                                        Duration::from_secs(1),
                                        listener.next(),
                                    )
                                    .await
                                    {
                                        Ok(notification) => {
                                            let data = notification.as_ref();
                                            log::warn!(
                                                "   📩 Response: {} bytes: {:02X?}",
                                                data.len(),
                                                &data[..data.len().min(32)]
                                            );

                                            // Decrypt response
                                            match encryption.aes_decrypt(data) {
                                                Ok(decrypted) => {
                                                    log::info!(
                                                        "   Decrypted: {:02X?}",
                                                        decrypted.as_slice()
                                                    );

                                                    // Parse MODBUS response
                                                    match parse_modbus_response(&decrypted) {
                                                        Ok(data_bytes) => {
                                                            if data_bytes.len() >= 2 {
                                                                let time_raw =
                                                                    u16::from_be_bytes([
                                                                        data_bytes[0],
                                                                        data_bytes[1],
                                                                    ]);
                                                                // Apply scale: divide by 4, multiply by 167
                                                                let time_minutes =
                                                                    (time_raw as f32 / 4.0) * 167.0;
                                                                log::warn!(
                                                                    "   ⏱️ Time Remaining: {:.0} minutes ({:.1} hours)",
                                                                    time_minutes,
                                                                    time_minutes / 60.0
                                                                );
                                                                break;
                                                            }
                                                        }
                                                        Err(e) => {
                                                            log::error!(
                                                                "   ❌ MODBUS parse error: {}",
                                                                e
                                                            );
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    log::warn!(
                                                        "   Decryption failed: {}, raw: {:02X?}",
                                                        e,
                                                        &data[..data.len().min(16)]
                                                    );
                                                }
                                            }
                                        }
                                        Err(_) => {
                                            if i % 5 == 0 && i > 0 {
                                                log::info!(
                                                    "   Waiting for response... ({}/30s)",
                                                    i
                                                );
                                            }
                                        }
                                    }
                                }

                                // Read DC output power
                                log::warn!("   Reading DC output power...");
                                let modbus_cmd = build_modbus_read_command(REG_DC_OUTPUT_POWER, 1);

                                match encryption.encrypt_modbus_command(modbus_cmd.as_slice()) {
                                    Ok(encrypted_cmd) => {
                                        if let Ok(_) = client
                                            .write_characteristic(
                                                write_char_helper,
                                                encrypted_cmd.as_slice(),
                                            )
                                            .await
                                        {
                                            log::warn!("   ✅ Command sent!");

                                            for _ in 0..10 {
                                                if let Ok(notification) =
                                                    embassy_time::with_timeout(
                                                        Duration::from_secs(1),
                                                        listener.next(),
                                                    )
                                                    .await
                                                    && let Ok(decrypted) = encryption
                                                        .aes_decrypt(notification.as_ref())
                                                    && let Ok(data_bytes) =
                                                        parse_modbus_response(&decrypted)
                                                    && data_bytes.len() >= 2
                                                {
                                                    let dc_power = u16::from_be_bytes([
                                                        data_bytes[0],
                                                        data_bytes[1],
                                                    ]);
                                                    log::warn!("   🔌 DC Output: {}W", dc_power);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => log::error!("   ❌ Encryption failed: {}", e),
                                }

                                // Read AC output power
                                log::warn!("   Reading AC output power...");
                                let modbus_cmd = build_modbus_read_command(REG_AC_OUTPUT_POWER, 1);

                                match encryption.encrypt_modbus_command(modbus_cmd.as_slice()) {
                                    Ok(encrypted_cmd) => {
                                        if let Ok(_) = client
                                            .write_characteristic(
                                                write_char_helper,
                                                encrypted_cmd.as_slice(),
                                            )
                                            .await
                                        {
                                            log::warn!("   ✅ Command sent!");

                                            for _ in 0..10 {
                                                if let Ok(notification) =
                                                    embassy_time::with_timeout(
                                                        Duration::from_secs(1),
                                                        listener.next(),
                                                    )
                                                    .await
                                                    && let Ok(decrypted) = encryption
                                                        .aes_decrypt(notification.as_ref())
                                                    && let Ok(data_bytes) =
                                                        parse_modbus_response(&decrypted)
                                                    && data_bytes.len() >= 2
                                                {
                                                    let ac_power = u16::from_be_bytes([
                                                        data_bytes[0],
                                                        data_bytes[1],
                                                    ]);
                                                    log::warn!("   ⚡ AC Output: {}W", ac_power);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => log::error!("   ❌ Encryption failed: {}", e),
                                }

                                // Read DC input (solar)
                                log::warn!("   Reading solar input...");
                                let modbus_cmd = build_modbus_read_command(REG_DC_INPUT_POWER, 1);

                                match encryption.encrypt_modbus_command(modbus_cmd.as_slice()) {
                                    Ok(encrypted_cmd) => {
                                        if let Ok(_) = client
                                            .write_characteristic(
                                                write_char_helper,
                                                encrypted_cmd.as_slice(),
                                            )
                                            .await
                                        {
                                            log::warn!("   ✅ Command sent!");

                                            for _ in 0..10 {
                                                if let Ok(notification) =
                                                    embassy_time::with_timeout(
                                                        Duration::from_secs(1),
                                                        listener.next(),
                                                    )
                                                    .await
                                                    && let Ok(decrypted) = encryption
                                                        .aes_decrypt(notification.as_ref())
                                                    && let Ok(data_bytes) =
                                                        parse_modbus_response(&decrypted)
                                                    && data_bytes.len() >= 2
                                                {
                                                    let solar_power = u16::from_be_bytes([
                                                        data_bytes[0],
                                                        data_bytes[1],
                                                    ]);
                                                    log::warn!(
                                                        "   ☀️ Solar Input: {}W",
                                                        solar_power
                                                    );
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => log::error!("   ❌ Encryption failed: {}", e),
                                }

                                // Read AC input power
                                log::warn!("   Reading AC input power...");
                                let modbus_cmd = build_modbus_read_command(REG_AC_INPUT_POWER, 1);

                                match encryption.encrypt_modbus_command(modbus_cmd.as_slice()) {
                                    Ok(encrypted_cmd) => {
                                        if let Ok(_) = client
                                            .write_characteristic(
                                                write_char_helper,
                                                encrypted_cmd.as_slice(),
                                            )
                                            .await
                                        {
                                            log::warn!("   ✅ Command sent!");

                                            for _ in 0..10 {
                                                if let Ok(notification) =
                                                    embassy_time::with_timeout(
                                                        Duration::from_secs(1),
                                                        listener.next(),
                                                    )
                                                    .await
                                                    && let Ok(decrypted) = encryption
                                                        .aes_decrypt(notification.as_ref())
                                                    && let Ok(data_bytes) =
                                                        parse_modbus_response(&decrypted)
                                                    && data_bytes.len() >= 2
                                                {
                                                    let ac_input = u16::from_be_bytes([
                                                        data_bytes[0],
                                                        data_bytes[1],
                                                    ]);
                                                    log::warn!("   🔌 AC Input: {}W", ac_input);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => log::error!("   ❌ Encryption failed: {}", e),
                                }

                                // Read AC input voltage
                                log::warn!("   Reading AC input voltage...");
                                let modbus_cmd = build_modbus_read_command(REG_AC_INPUT_VOLTAGE, 1);

                                match encryption.encrypt_modbus_command(modbus_cmd.as_slice()) {
                                    Ok(encrypted_cmd) => {
                                        if let Ok(_) = client
                                            .write_characteristic(
                                                write_char_helper,
                                                encrypted_cmd.as_slice(),
                                            )
                                            .await
                                        {
                                            log::warn!("   ✅ Command sent!");

                                            for _ in 0..10 {
                                                if let Ok(notification) =
                                                    embassy_time::with_timeout(
                                                        Duration::from_secs(1),
                                                        listener.next(),
                                                    )
                                                    .await
                                                    && let Ok(decrypted) = encryption
                                                        .aes_decrypt(notification.as_ref())
                                                    && let Ok(data_bytes) =
                                                        parse_modbus_response(&decrypted)
                                                    && data_bytes.len() >= 2
                                                {
                                                    let voltage_raw = u16::from_be_bytes([
                                                        data_bytes[0],
                                                        data_bytes[1],
                                                    ]);
                                                    let voltage = voltage_raw as f32 / 10.0;
                                                    log::warn!(
                                                        "   ⚡ AC Input Voltage: {:.1}V",
                                                        voltage
                                                    );
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => log::error!("   ❌ Encryption failed: {}", e),
                                }

                                // Read all control registers
                                log::warn!("");
                                log::warn!("🎛️ Reading control registers...");

                                // Helper macro to read a register
                                macro_rules! read_reg {
                                    ($reg:expr, $name:expr, $emoji:expr) => {
                                        log::warn!("   Reading {}...", $name);
                                        let modbus_cmd = build_modbus_read_command($reg, 1);
                                        if let Ok(encrypted_cmd) =
                                            encryption.encrypt_modbus_command(modbus_cmd.as_slice())
                                        {
                                            if let Ok(_) = client
                                                .write_characteristic(
                                                    write_char_helper,
                                                    encrypted_cmd.as_slice(),
                                                )
                                                .await
                                            {
                                                for _ in 0..10 {
                                                    if let Ok(notification) =
                                                        embassy_time::with_timeout(
                                                            Duration::from_secs(1),
                                                            listener.next(),
                                                        )
                                                        .await
                                                        && let Ok(decrypted) = encryption
                                                            .aes_decrypt(notification.as_ref())
                                                        && let Ok(data_bytes) =
                                                            parse_modbus_response(&decrypted)
                                                        && data_bytes.len() >= 2
                                                    {
                                                        let value = u16::from_be_bytes([
                                                            data_bytes[0],
                                                            data_bytes[1],
                                                        ]);
                                                        log::warn!(
                                                            "   {} {}: {}",
                                                            $emoji,
                                                            $name,
                                                            value
                                                        );
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    };
                                }

                                read_reg!(REG_CTRL_AC, "AC Output Switch", "🔌");
                                read_reg!(REG_CTRL_DC, "DC Output Switch", "⚡");
                                read_reg!(REG_CTRL_ECO_DC, "ECO Mode DC", "🌱");
                                read_reg!(REG_CTRL_ECO_TIME_MODE_DC, "ECO Time Mode DC", "⏰");
                                read_reg!(REG_CTRL_ECO_MIN_POWER_DC, "ECO Min Power DC", "📊");
                                read_reg!(REG_CTRL_ECO_AC, "ECO Mode AC", "🌱");
                                read_reg!(REG_CTRL_ECO_TIME_MODE_AC, "ECO Time Mode AC", "⏰");
                                read_reg!(REG_CTRL_ECO_MIN_POWER_AC, "ECO Min Power AC", "📊");
                                read_reg!(REG_CTRL_CHARGING_MODE, "Charging Mode", "🔋");
                                read_reg!(REG_CTRL_POWER_LIFTING, "Power Lifting", "💪");
                            }
                            Err(e) => {
                                log::error!("   ❌ Failed to send command: {:?}", e);
                            }
                        }
                    }
                    Err(e) => {
                        log::error!("   ❌ Failed to encrypt command: {}", e);
                    }
                }

                log::warn!("");
                log::warn!("✅ Test complete!");
                true
            };

            // Run GATT task and ALL operations concurrently
            let result = embassy_futures::select::select(client.task(), subscribe_and_wait).await;

            let encryption_detected = match result {
                embassy_futures::select::Either::First(res) => {
                    log::error!("❌ GATT client task exited early: {:?}", res);
                    false
                }
                embassy_futures::select::Either::Second(encrypted) => encrypted,
            };

            log::warn!("👋 Disconnecting...");
            drop(conn);

            Ok(encryption_detected)
        }
        Ok(Err(e)) => {
            log::error!("❌ Connection failed: {:?}", e);
            log::error!("");
            log::error!("🔍 DIAGNOSIS:");
            log::error!("   ❌ Device is NOT in connectable mode");
            log::error!("   💡 Possible reasons:");
            log::error!("      1. Device only connects to already-paired devices");
            log::error!("      2. Device requires activation via official app first");
            log::error!("      3. Device is in 'broadcast only' mode");
            log::error!("   📱 Try: Open Bluetti app and connect to device first");
            log::error!("   📱 Then: Try this test again while app is connected");
            Ok(false)
        }
        Err(_) => {
            log::error!("❌ Connection failed: Timeout (15s)");
            log::error!("");
            log::error!("🔍 DIAGNOSIS:");
            log::error!("   ❌ Device is NOT in connectable mode");
            log::error!("   💡 Possible reasons:");
            log::error!("      1. Device only connects to already-paired devices");
            log::error!("      2. Device requires activation via official app first");
            log::error!("      3. Device is in 'broadcast only' mode");
            log::error!("   📱 Try: Open Bluetti app and connect to device first");
            log::error!("   📱 Then: Try this test again while app is connected");
            Ok(false)
        }
    }
}

struct Printer;

impl EventHandler for Printer {
    #[allow(clippy::large_stack_frames)]
    fn on_adv_reports(&self, mut it: LeAdvReportsIter) {
        while let Some(Ok(report)) = it.next() {
            let ad_data = parse_advertising_data(report.data);
            let addr = report.addr;
            let addr_kind = report.addr_kind;
            let event_kind = report.event_kind;

            // Update device map (blocking lock ensures no data is lost)
            critical_section::with(|cs| {
                let mut devices = DEVICES.borrow(cs).borrow_mut();

                // Check if this is the Bluetti device
                let is_bluetti = addr.raw() == BLUETTI_MAC;
                if is_bluetti {
                    // Store the address type for connection
                    *BLUETTI_ADDR_KIND.borrow(cs).borrow_mut() = Some(addr_kind);
                }

                match devices.get_mut(&addr) {
                    Some(dev) => {
                        // Update existing device - merge new data
                        dev.addr_kind = addr_kind; // Update in case it changes
                        if let Some(name) = ad_data.name
                            && dev.name.is_none()
                        {
                            let mut device_name = String::<32>::new();
                            for ch in name.chars().take(32) {
                                if device_name.push(ch).is_err() {
                                    break;
                                }
                            }
                            dev.name = Some(device_name);
                        }
                        if ad_data.flags.is_some() {
                            dev.flags = ad_data.flags;
                        }
                        if ad_data.tx_power.is_some() {
                            dev.tx_power = ad_data.tx_power;
                        }
                        if ad_data.appearance.is_some() {
                            dev.appearance = ad_data.appearance;
                        }
                        if ad_data.manufacturer_id.is_some() {
                            dev.manufacturer_id = ad_data.manufacturer_id;
                        }
                        // Merge service UUIDs
                        for uuid in ad_data.service_uuids_16.iter() {
                            if !dev.service_uuids_16.contains(uuid)
                                && !dev.service_uuids_16.is_full()
                            {
                                let _ = dev.service_uuids_16.push(*uuid);
                            }
                        }
                        dev.rssi = report.rssi;
                        dev.last_seen = Instant::now();
                        if !dev.events_seen.contains(&event_kind) {
                            let _ = dev.events_seen.push(event_kind);
                        }
                    }
                    None => {
                        // New device
                        let name_string = ad_data.name.map(|n| {
                            let mut device_name = String::<32>::new();
                            for ch in n.chars().take(32) {
                                if device_name.push(ch).is_err() {
                                    break;
                                }
                            }
                            device_name
                        });

                        let mut events = Vec::new();
                        let _ = events.push(event_kind);
                        let _ = devices.insert(
                            addr,
                            DeviceInfo {
                                addr: report.addr,
                                addr_kind,
                                name: name_string,
                                flags: ad_data.flags,
                                tx_power: ad_data.tx_power,
                                service_uuids_16: ad_data.service_uuids_16.clone(),
                                manufacturer_id: ad_data.manufacturer_id,
                                appearance: ad_data.appearance,
                                rssi: report.rssi,
                                last_seen: Instant::now(),
                                events_seen: events,
                            },
                        );
                    }
                }
            });
        }
    }
}

// Comprehensive advertising data parser
// Each AD structure: [Length] [Type] [Data...]
// where Length = size of (Type + Data)
fn parse_advertising_data(adv_data: &[u8]) -> AdvertisingData<'_> {
    let mut result = AdvertisingData::default();
    let mut i = 0;

    while i < adv_data.len() {
        let len = adv_data[i] as usize;
        if len == 0 || i + len >= adv_data.len() {
            break;
        }

        let ad_type = adv_data[i + 1];
        let data = &adv_data[i + 2..i + 1 + len]; // Already correct length from Length byte

        match ad_type {
            // 0x01 - Flags (1 byte)
            0x01 if !data.is_empty() => {
                result.flags = Some(data[0]);
            }
            // 0x02 - Incomplete List of 16-bit Service UUIDs
            // 0x03 - Complete List of 16-bit Service UUIDs (2 bytes per UUID)
            0x02 | 0x03 if data.len() >= 2 => {
                for chunk in data.chunks_exact(2) {
                    let uuid = u16::from_le_bytes([chunk[0], chunk[1]]);
                    if !result.service_uuids_16.is_full() {
                        let _ = result.service_uuids_16.push(uuid);
                    }
                }
            }
            // 0x08 - Shortened Local Name
            // 0x09 - Complete Local Name (UTF-8 string)
            0x08 | 0x09 if !data.is_empty() => {
                if let Ok(name) = core::str::from_utf8(data) {
                    result.name = Some(name);
                }
            }
            // 0x0A - Tx Power Level (1 signed byte)
            0x0A if !data.is_empty() => {
                result.tx_power = Some(data[0] as i8);
            }
            // 0x19 - Appearance (2 bytes, little-endian)
            0x19 if data.len() >= 2 => {
                result.appearance = Some(u16::from_le_bytes([data[0], data[1]]));
            }
            // 0xFF - Manufacturer Specific Data (Company ID: 2 bytes LE + data)
            0xFF if data.len() >= 2 => {
                result.manufacturer_id = Some(u16::from_le_bytes([data[0], data[1]]));
                // Note: remaining bytes (data[2..]) are manufacturer-specific payload
            }
            _ => {} // Ignore unknown/unsupported types
        }

        i += 1 + len;
    }

    result
}

// Task that prints device list every 5 seconds
#[embassy_executor::task]
#[allow(clippy::large_stack_frames)]
async fn device_printer_task() {
    loop {
        Timer::after(Duration::from_secs(5)).await;

        // Skip printing if Bluetti is connected
        let is_connected = critical_section::with(|cs| *BLUETTI_CONNECTED.borrow(cs).borrow());
        if is_connected {
            continue; // Don't print devices while connected to Bluetti
        }

        info!("========== BLE Devices (Last 5s) ==========");

        // Borrow the device map within a critical section and create snapshot
        let (count, devices_snapshot): (usize, heapless::Vec<(BdAddr, DeviceInfo), MAX_DEVICES>) =
            critical_section::with(|cs| {
                let devices = DEVICES.borrow(cs).borrow();
                let count = devices.len();
                let snapshot: heapless::Vec<_, MAX_DEVICES> =
                    devices.iter().map(|(k, v)| (*k, v.clone())).collect();
                (count, snapshot)
            });

        if count == 0 {
            info!("No devices found");
        } else {
            info!("Found {} device(s):", count);
            for (_, dev) in devices_snapshot.iter() {
                use core::fmt::Write;

                let name = dev.name.as_ref().map(|n| n.as_str()).unwrap_or("<no name>");
                let age = Instant::now().duration_since(dev.last_seen).as_millis();

                // Check if this is the Bluetti device
                let is_bluetti = dev.addr.raw() == BLUETTI_MAC;

                // Build extra info string
                let mut extra = heapless::String::<128>::new();
                if let Some(flags) = dev.flags {
                    let _ = write!(extra, " Flags:0x{:02X}", flags);
                }
                if let Some(tx_pwr) = dev.tx_power {
                    let _ = write!(extra, " TxPwr:{}dBm", tx_pwr);
                }
                if let Some(appear) = dev.appearance {
                    let _ = write!(extra, " Appear:0x{:04X}", appear);
                }
                if let Some(mfr) = dev.manufacturer_id {
                    let _ = write!(extra, " Mfr:0x{:04X}", mfr);
                }
                if !dev.service_uuids_16.is_empty() {
                    let _ = write!(extra, " Svc:[");
                    for (i, uuid) in dev.service_uuids_16.iter().enumerate() {
                        if i > 0 {
                            let _ = extra.push_str(",");
                        }
                        let _ = write!(extra, "0x{:04X}", uuid);
                    }
                    let _ = extra.push_str("]");
                }

                if is_bluetti {
                    let addr_type = match dev.addr_kind {
                        AddrKind::PUBLIC => "PUBLIC",
                        AddrKind::RANDOM => "RANDOM",
                        _ => "UNKNOWN",
                    };
                    let _ = write!(extra, " AddrType:{}", addr_type);
                    let _ = extra.push_str(" 🔵BLUETTI");
                }

                if is_bluetti {
                    log::warn!(
                        "  {:02X?} | {:<32} | RSSI: {:>3} | Events: {:?} | Age: {:>5}ms{}",
                        dev.addr.raw(),
                        name,
                        dev.rssi,
                        dev.events_seen.as_slice(),
                        age,
                        extra.as_str()
                    );
                } else {
                    info!(
                        "  {:02X?} | {:<32} | RSSI: {:>3} | Events: {:?} | Age: {:>5}ms{}",
                        dev.addr.raw(),
                        name,
                        dev.rssi,
                        dev.events_seen.as_slice(),
                        age,
                        extra.as_str()
                    );
                }
            }
        }

        info!("===========================================");
    }
}

// Bluetti device connection and communication
// NOTE: Currently disabled - requires GATT client architecture
// The scanner will detect and display Bluetti devices with full advertising data
// To enable connection, would need to implement:
// 1. GATT client for characteristic read/write
// 2. Encryption handshake (requires official Bluetti library or reverse engineering)
// 3. MODBUS-over-BLE protocol implementation
//
// For now, the comprehensive advertising data parser shows all Bluetti device info
// including name, manufacturer ID, services, etc. from the advertising packets
#[allow(dead_code, unused_variables)]
#[embassy_executor::task]
async fn bluetti_handler_task_disabled() {
    // Placeholder - full implementation requires GATT client
    info!("Bluetti handler task disabled - see scanner output for device info");
}

// DISABLED: Full Bluetti connection code - kept for reference
// Requires GATT client API which may not be available in current trouble-host version
// Uncomment and set cfg feature to enable

// Read device name from standard BLE characteristic 0x2A00

// Perform Bluetti encryption handshake
// Returns status: 0=init, 1-2=auth, 3=checking SN, 4=complete

// Attempt to read battery info via MODBUS

// Old disabled connection function - kept for reference
