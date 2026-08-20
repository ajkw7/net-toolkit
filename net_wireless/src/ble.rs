//! Bluetooth Low Energy via the host OS's own BLE central stack (BlueZ,
//! WinRT, CoreBluetooth), through `btleplug`. Its API is async (needs a
//! Tokio reactor); this module owns a [`tokio::runtime::Runtime`] and
//! blocks on it internally so callers get this crate's usual sync style.

use std::time::Duration;

use btleplug::api::{
    Central, Characteristic, Manager as _, Peripheral as _, ScanFilter, WriteType,
};
pub use btleplug::platform::PeripheralId;
use btleplug::platform::{Adapter, Manager, Peripheral};
pub use uuid::Uuid;

use crate::error::ShortRangeError;

/// One BLE peripheral discovered by [`BleCentral::scan`].
#[derive(Debug, Clone)]
pub struct BleDeviceInfo {
    /// The peripheral's platform-specific identifier, used to connect to it.
    pub id: PeripheralId,
    /// Advertised local name, if the peripheral included one.
    pub local_name: Option<String>,
    /// Received signal strength in dBm, if reported by the backend.
    pub rssi: Option<i16>,
}

fn backend_err(e: impl std::fmt::Display) -> ShortRangeError {
    ShortRangeError::Backend(e.to_string())
}

/// A BLE central backed by the host OS's own Bluetooth stack.
pub struct BleCentral {
    runtime: tokio::runtime::Runtime,
    adapter: Adapter,
}

impl BleCentral {
    /// Opens the host's first Bluetooth adapter. Fails with
    /// [`ShortRangeError::Unavailable`] if the host has none — the honest
    /// outcome on a machine with no Bluetooth radio, not a panic.
    pub fn new() -> Result<Self, ShortRangeError> {
        let runtime = tokio::runtime::Runtime::new().map_err(backend_err)?;
        let adapter = runtime.block_on(async {
            let manager = Manager::new().await.map_err(backend_err)?;
            let adapters = manager.adapters().await.map_err(backend_err)?;
            adapters
                .into_iter()
                .next()
                .ok_or(ShortRangeError::Unavailable)
        })?;
        Ok(Self { runtime, adapter })
    }

    /// Scans for `duration`, then returns everything discovered so far.
    pub fn scan(&self, duration: Duration) -> Result<Vec<BleDeviceInfo>, ShortRangeError> {
        self.runtime.block_on(async {
            self.adapter
                .start_scan(ScanFilter::default())
                .await
                .map_err(backend_err)?;
            tokio::time::sleep(duration).await;
            if let Err(e) = self.adapter.stop_scan().await {
                log::warn!("BLE stop_scan failed, adapter may keep scanning: {e}");
            }

            let peripherals = self.adapter.peripherals().await.map_err(backend_err)?;
            let mut out = Vec::with_capacity(peripherals.len());
            for p in peripherals {
                let props = p.properties().await.map_err(backend_err)?;
                let (local_name, rssi) = props.map_or((None, None), |p| (p.local_name, p.rssi));
                out.push(BleDeviceInfo {
                    id: p.id(),
                    local_name,
                    rssi,
                });
            }
            Ok(out)
        })
    }

    /// Connects to `id`, discovers its GATT services, and reads the
    /// characteristic matching `characteristic_uuid`. Always disconnects
    /// before returning — `btleplug`'s `Peripheral` doesn't disconnect on
    /// drop, so skipping this would leak a connection on every call.
    pub fn read_characteristic(
        &self,
        id: &PeripheralId,
        characteristic_uuid: Uuid,
    ) -> Result<Vec<u8>, ShortRangeError> {
        self.runtime.block_on(async {
            let peripheral = self.connect(id).await?;
            let result = match find_characteristic(&peripheral, characteristic_uuid) {
                Ok(characteristic) => peripheral.read(&characteristic).await.map_err(backend_err),
                Err(e) => Err(e),
            };
            Self::disconnect(&peripheral).await;
            result
        })
    }

    /// Same connection-lifecycle guarantee as [`read_characteristic`](Self::read_characteristic).
    pub fn write_characteristic(
        &self,
        id: &PeripheralId,
        characteristic_uuid: Uuid,
        data: &[u8],
        with_response: bool,
    ) -> Result<(), ShortRangeError> {
        self.runtime.block_on(async {
            let peripheral = self.connect(id).await?;
            let write_type = if with_response {
                WriteType::WithResponse
            } else {
                WriteType::WithoutResponse
            };
            let result = match find_characteristic(&peripheral, characteristic_uuid) {
                Ok(characteristic) => peripheral
                    .write(&characteristic, data, write_type)
                    .await
                    .map_err(backend_err),
                Err(e) => Err(e),
            };
            Self::disconnect(&peripheral).await;
            result
        })
    }

    async fn connect(&self, id: &PeripheralId) -> Result<Peripheral, ShortRangeError> {
        let peripheral = self
            .adapter
            .peripheral(id)
            .await
            .map_err(|_| ShortRangeError::DeviceNotFound)?;
        peripheral.connect().await.map_err(backend_err)?;
        if let Err(e) = peripheral.discover_services().await {
            Self::disconnect(&peripheral).await;
            return Err(backend_err(e));
        }
        Ok(peripheral)
    }

    async fn disconnect(peripheral: &Peripheral) {
        if let Err(e) = peripheral.disconnect().await {
            log::warn!("BLE disconnect failed, connection may remain open: {e}");
        }
    }
}

fn find_characteristic(
    peripheral: &Peripheral,
    uuid: Uuid,
) -> Result<Characteristic, ShortRangeError> {
    peripheral
        .characteristics()
        .into_iter()
        .find(|c| c.uuid == uuid)
        .ok_or(ShortRangeError::DeviceNotFound)
}
