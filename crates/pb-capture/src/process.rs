use std::net::IpAddr;

/// Resolves the owning process image name/path for a local TCP or UDP source port.
pub fn resolve_process_for_port(local_ip: IpAddr, local_port: u16, is_udp: bool) -> Option<String> {
    #[cfg(windows)]
    {
        windows_impl::resolve_process_for_port(local_ip, local_port, is_udp)
    }
    #[cfg(not(windows))]
    {
        let _ = (local_ip, local_port, is_udp);
        None
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::net::IpAddr;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    pub fn resolve_process_for_port(local_ip: IpAddr, local_port: u16, is_udp: bool) -> Option<String> {
        if is_udp {
            return None;
        }
        let IpAddr::V4(v4) = local_ip else {
            return None;
        };
        let target_ip = u32::from_ne_bytes(v4.octets());
        let target_port = local_port.to_be() as u32;

        unsafe {
            let mut size = 0u32;
            let rc = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if rc != NO_ERROR {
                return None;
            }

            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                table.dwNumEntries as usize,
            );

            for row in rows {
                let row_port = row.dwLocalPort & 0xFFFF;
                if row_port == target_port && (row.dwLocalAddr == target_ip || row.dwLocalAddr == 0) {
                    return pid_to_image_path(row.dwOwningPid);
                }
            }
        }
        None
    }

    unsafe fn pid_to_image_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut wide = vec![0u16; 1024];
        let mut len = wide.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, wide.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok != 0 && len > 0 {
            Some(String::from_utf16_lossy(&wide[..len as usize]))
        } else {
            None
        }
    }
}
