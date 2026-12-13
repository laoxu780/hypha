use std::io;
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};

use anyhow::{ensure, Context, Result};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
    GetBestRoute2, GetIpForwardTable2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    NlroManual, AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
};

use super::{Entry, Path, Prefix, RouteBackend, SelectedRoute};

// Unlike the interface index, the LUID is stable across adapter disable/enable.
pub(super) type Interface = u64;

pub(crate) struct SystemRoutes {
    if_index: Option<u32>,
    metric: u32,
}

impl SystemRoutes {
    pub(super) fn new(_if_name: Option<String>, if_index: Option<u32>) -> Self {
        Self {
            if_index,
            // IP Helper has no per-route owner field. Use an uncommon per-worker
            // metric for the rows we create. The /1 and /32 lengths set precedence.
            metric: 0x4000 | u32::from(rand::random::<u16>() & 0x3fff),
        }
    }
}

fn status(code: u32, operation: &str) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32)).context(operation.to_owned())
    }
}

fn sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            ..Default::default()
        },
    }
}

fn ipv4(address: SOCKADDR_INET) -> Result<Ipv4Addr> {
    // The family is the first field of each SOCKADDR_INET variant.
    ensure!(
        unsafe { address.si_family } == AF_INET,
        "expected an IPv4 route address"
    );
    Ok(Ipv4Addr::from(
        unsafe { address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes(),
    ))
}

fn path(row: &MIB_IPFORWARD_ROW2) -> Result<Path> {
    let gateway = ipv4(row.NextHop)?;
    Ok(Path {
        interface: unsafe { row.InterfaceLuid.Value },
        gateway: (!gateway.is_unspecified()).then_some(gateway),
    })
}

fn row((net, len): Prefix, path: &Path, metric: u32) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // Initialize the remaining fields to the platform defaults for new routes.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.DestinationPrefix.Prefix = sockaddr(net);
    row.DestinationPrefix.PrefixLength = len;
    row.InterfaceLuid = NET_LUID_LH {
        Value: path.interface,
    };
    row.NextHop = sockaddr(path.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED));
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

impl RouteBackend for SystemRoutes {
    fn tun_path(&mut self) -> Result<Path> {
        let index = self
            .if_index
            .context("missing Windows TUN interface index")?;
        let mut luid = NET_LUID_LH::default();
        status(
            unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) },
            "could not resolve Windows TUN interface LUID",
        )?;
        Ok(Path {
            interface: unsafe { luid.Value },
            gateway: None,
        })
    }

    fn exact(&mut self, (net, len): Prefix) -> Result<Vec<Entry>> {
        let mut table = null_mut();
        status(
            unsafe { GetIpForwardTable2(AF_INET, &mut table) },
            "could not read Windows IPv4 route table",
        )?;
        ensure!(!table.is_null(), "Windows IPv4 route table was missing");
        // IP Helper allocates a table with NumEntries consecutive rows starting at Table.
        unsafe {
            let count = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts(
                std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
                count,
            );
            let mut entries = Vec::new();
            let result = rows.iter().try_for_each(|row| -> Result<()> {
                if row.DestinationPrefix.PrefixLength == len
                    && ipv4(row.DestinationPrefix.Prefix)? == net
                {
                    entries.push(Entry {
                        path: Some(path(row)?),
                        marked: row.Metric == self.metric
                            && row.Protocol == MIB_IPPROTO_NETMGMT
                            && row.Origin == NlroManual,
                        usable: true,
                        cached: false,
                    });
                }
                Ok(())
            });
            FreeMibTable(table.cast());
            result.map(|()| entries)
        }
    }

    fn best_route(&mut self, host: Ipv4Addr) -> Result<SelectedRoute> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        status(
            unsafe { GetBestRoute2(null(), 0, null(), &sockaddr(host), 0, &mut row, &mut source) },
            &format!("could not find Windows IPv4 route to {host}"),
        )?;
        Ok(SelectedRoute {
            path: path(&row)?,
            prefix_len: row.DestinationPrefix.PrefixLength,
        })
    }

    fn add(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        status(
            unsafe { CreateIpForwardEntry2(&row(prefix, path, self.metric)) },
            "could not create Windows route",
        )
    }

    fn delete(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        // The API keys on the prefix, interface LUID and next hop. The caller verifies
        // the manual route marker and metric before attempting deletion.
        status(
            unsafe { DeleteIpForwardEntry2(&row(prefix, path, self.metric)) },
            "could not delete Windows route",
        )
    }
}
