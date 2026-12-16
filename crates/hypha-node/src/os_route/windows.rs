use std::{collections::BTreeMap, ffi::c_void, io, net::Ipv4Addr, ptr};

use anyhow::{ensure, Context, Result};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2,
            FreeMibTable, GetBestRoute, GetIpForwardTable2, InitializeIpForwardEntry,
            MIB_IPFORWARDROW, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
    },
};

use super::{Entry, Path, Prefix, RouteBackend, SelectedRoute};

const METRIC: u32 = 5;

pub(crate) struct SystemRoutes {
    luid: u64,
    owned: BTreeMap<Prefix, Path>,
}

impl SystemRoutes {
    pub(super) fn new(_name: String, index: Option<u32>) -> Result<Self> {
        Ok(Self {
            luid: luid_for_index(index.context("missing Wintun index")?)?,
            owned: BTreeMap::new(),
        })
    }

    fn tun(&self) -> Path {
        Path {
            interface: self.luid.to_string(),
            gateway: None,
        }
    }
}

fn luid_for_index(index: u32) -> Result<u64> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: the pointer is valid for the duration of this synchronous call.
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
    // SAFETY: Value is the integral representation of NET_LUID_LH.
    Ok(unsafe { luid.Value })
}

fn route_key(prefix: Prefix, path: &Path) -> Result<MIB_IPFORWARD_ROW2> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: Windows initializes the caller-allocated row.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH {
        Value: path.interface.parse::<u64>()?,
    };
    row.DestinationPrefix.Prefix = sockaddr(prefix.0);
    row.DestinationPrefix.PrefixLength = prefix.1;
    row.NextHop = sockaddr(path.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED));
    row.Metric = METRIC;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    Ok(row)
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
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
            ..SOCKADDR_IN::default()
        },
    }
}

fn v4(address: SOCKADDR_INET) -> Option<Ipv4Addr> {
    // SAFETY: verify the discriminant before accessing the IPv4 representation.
    unsafe {
        (address.si_family == AF_INET)
            .then(|| Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
    }
}

fn path(row: &MIB_IPFORWARD_ROW2) -> Option<Path> {
    let gateway = v4(row.NextHop)?;
    Some(Path {
        // SAFETY: Value is the integral representation of NET_LUID_LH.
        interface: unsafe { row.InterfaceLuid.Value }.to_string(),
        gateway: (!gateway.is_unspecified()).then_some(gateway),
    })
}

fn ipv4_routes() -> Result<Vec<MIB_IPFORWARD_ROW2>> {
    struct Table(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a successful GetIpForwardTable2 call.
            unsafe { FreeMibTable(self.0.cast::<c_void>()) };
        }
    }
    let mut table = ptr::null_mut();
    // SAFETY: this synchronous API initializes the table pointer on success.
    check(unsafe { GetIpForwardTable2(AF_INET, &mut table) })?;
    ensure!(!table.is_null(), "Windows returned a null route table");
    let table = Table(table);
    // SAFETY: Table is a variable-length Windows allocation with NumEntries inline rows.
    let rows = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    Ok(rows.to_vec())
}

impl RouteBackend for SystemRoutes {
    fn delete_matches_owner(&self) -> bool {
        true
    }

    fn tun_path(&mut self) -> Result<Path> {
        Ok(self.tun())
    }

    fn exact(&mut self, prefix: Prefix) -> Result<Vec<Entry>> {
        let owned = self.owned.get(&prefix);
        Ok(ipv4_routes()?
            .iter()
            .filter_map(|row| table_entry(row, prefix, owned))
            .collect())
    }

    fn best_route(&mut self, host: Ipv4Addr) -> Result<SelectedRoute> {
        let mut row = MIB_IPFORWARDROW::default();
        // GetBestRoute resolves IPv4 without a caller-selected interface. GetBestRoute2
        // requires an interface index or LUID for its lookup.
        // SAFETY: the output row is writable for the duration of the call.
        check(unsafe { GetBestRoute(u32::from_ne_bytes(host.octets()), 0, &mut row) })?;
        let gateway = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
        Ok(SelectedRoute {
            path: Path {
                interface: luid_for_index(row.dwForwardIfIndex)?.to_string(),
                gateway: (!gateway.is_unspecified()).then_some(gateway),
            },
            prefix_len: u32::from_be_bytes(row.dwForwardMask.to_ne_bytes()).leading_ones() as u8,
        })
    }

    fn add(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        ensure!(
            *path == self.tun() || (prefix.1 == 32 && path.interface != self.tun().interface),
            "only host bypasses can use a non-Hypha interface"
        );
        let row = route_key(prefix, path)?;
        // SAFETY: the caller-owned row contains the prefix, interface LUID and next hop.
        check(unsafe { CreateIpForwardEntry2(&row) })?;
        self.owned.insert(prefix, path.clone());
        Ok(())
    }

    fn delete_owned(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        if self
            .exact(prefix)?
            .iter()
            .any(|entry| entry.marked && entry.path.as_ref() == Some(path))
        {
            let row = route_key(prefix, path)?;
            // SAFETY: IP Helper matches the prefix, interface LUID and next hop in this row.
            check(unsafe { DeleteIpForwardEntry2(&row) })?;
        }
        self.owned.remove(&prefix);
        Ok(())
    }
}

fn table_entry(row: &MIB_IPFORWARD_ROW2, prefix: Prefix, owned: Option<&Path>) -> Option<Entry> {
    if v4(row.DestinationPrefix.Prefix) != Some(prefix.0)
        || row.DestinationPrefix.PrefixLength != prefix.1
    {
        return None;
    }
    let path = path(row);
    let marked = path.as_ref().is_some_and(|path| Some(path) == owned)
        && row.Protocol == MIB_IPPROTO_NETMGMT
        && row.Metric == METRIC;
    Some(Entry {
        usable: path.is_some() && row.ValidLifetime != 0,
        marked,
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_keys_bind_tun_and_underlay_to_their_exact_luid_and_next_hop() {
        let tun = Path {
            interface: "100".into(),
            gateway: None,
        };
        let underlay = Path {
            interface: "200".into(),
            gateway: Some("192.0.2.1".parse().unwrap()),
        };
        let on_link = Path {
            interface: "200".into(),
            gateway: None,
        };
        for (prefix, expected) in [
            (("10.8.0.0".parse().unwrap(), 16), &tun),
            (("203.0.113.7".parse().unwrap(), 32), &underlay),
            (("203.0.113.8".parse().unwrap(), 32), &on_link),
        ] {
            let row = route_key(prefix, expected).unwrap();
            assert_eq!(path(&row).as_ref(), Some(expected));
            assert_eq!(v4(row.DestinationPrefix.Prefix), Some(prefix.0));
            assert_eq!(row.DestinationPrefix.PrefixLength, prefix.1);
            assert_eq!(row.Metric, 5);
            assert_eq!(row.Protocol, MIB_IPPROTO_NETMGMT);
        }
    }

    #[test]
    fn only_a_created_route_with_an_unchanged_full_path_is_marked() {
        let prefix = ("203.0.113.7".parse().unwrap(), 32);
        let owned = Path {
            interface: "200".into(),
            gateway: Some("192.0.2.1".parse().unwrap()),
        };
        let mut row = route_key(prefix, &owned).unwrap();
        assert!(table_entry(&row, prefix, Some(&owned)).unwrap().marked);
        assert!(!table_entry(&row, prefix, None).unwrap().marked);
        row.NextHop = sockaddr("192.0.2.2".parse().unwrap());
        assert!(!table_entry(&row, prefix, Some(&owned)).unwrap().marked);
        row.NextHop = sockaddr("192.0.2.1".parse().unwrap());
        row.InterfaceLuid = NET_LUID_LH { Value: 201 };
        assert!(!table_entry(&row, prefix, Some(&owned)).unwrap().marked);
        row.InterfaceLuid = NET_LUID_LH { Value: 200 };
        row.Metric += 1;
        assert!(!table_entry(&row, prefix, Some(&owned)).unwrap().marked);
    }
}
