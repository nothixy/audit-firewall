#![allow(unused)]

#[repr(C)]
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SocketInfo
{
    pub address: Option<std::net::IpAddr>,
    pub port: u16,
    #[serde(skip)]
    pub found: bool,
}

#[repr(C)]
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Process
{
    pub name: String,
    pid: u32,
    #[serde(skip)]
    pub auid: u32,
    #[serde(skip)]
    fd: usize,
}

#[repr(C)]
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BindListenAddress
{
    pub socket: SocketInfo,
    pub process: Process,
    #[serde(skip)]
    pub bind: bool,
    #[serde(skip)]
    pub listen: bool,
    #[serde(skip)]
    last_modified: Option<std::time::Instant>,
}

const MAX_TIME_SECONDS: u64 = 10;

fn auparse_sockaddr(
    state: *mut crate::bindings::opaque,
    socket_info: &mut BindListenAddress,
) -> Result<(), Box<dyn std::error::Error>>
{
    let saddr = unsafe {
        crate::bindings::auparse_find_field(
            state,
            std::ffi::CString::new("saddr")?.as_ptr(),
        )
    };
    if saddr.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }

    let address_family = unsafe {
        std::ffi::CStr::from_ptr(
            crate::bindings::auparse_interpret_sock_family(state),
        )
    };
    match address_family.to_string_lossy().to_string().as_str()
    {
        "inet" | "inet6" =>
        {
            let port_str = unsafe {
                std::ffi::CStr::from_ptr(
                    crate::bindings::auparse_interpret_sock_port(state),
                )
            };
            let port = (port_str.to_string_lossy()).parse::<u16>()?;
            let address_str = unsafe {
                std::ffi::CStr::from_ptr(
                    crate::bindings::auparse_interpret_sock_address(state),
                )
            };
            let address = <std::net::IpAddr as std::str::FromStr>::from_str(
                &address_str.to_string_lossy(),
            )?;
            socket_info.socket.address = Some(address);
            socket_info.socket.port = port;
            socket_info.socket.found = true;
        },
        _ =>
        {
            return Err(Box::from("Unknown socket family"));
        },
    }

    Ok(())
}

fn auparse_syscall(
    state: *mut crate::bindings::opaque,
    socket_info: &mut BindListenAddress,
) -> Result<(), Box<dyn std::error::Error>>
{
    let pid_ptr = unsafe {
        crate::bindings::auparse_find_field(
            state,
            std::ffi::CString::new("pid")?.as_ptr(),
        )
    };
    if pid_ptr.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    let pid = unsafe { std::ffi::CStr::from_ptr(pid_ptr) };
    unsafe { crate::bindings::auparse_first_field(state) };
    let auid_ptr = unsafe {
        crate::bindings::auparse_find_field(
            state,
            std::ffi::CString::new("auid")?.as_ptr(),
        )
    };
    if auid_ptr.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    let auid = unsafe { std::ffi::CStr::from_ptr(auid_ptr) };
    unsafe { crate::bindings::auparse_first_field(state) };
    let fd_ptr = unsafe {
        crate::bindings::auparse_find_field(
            state,
            std::ffi::CString::new("a0")?.as_ptr(),
        )
    };
    if fd_ptr.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    let fd = unsafe { std::ffi::CStr::from_ptr(fd_ptr) };
    unsafe { crate::bindings::auparse_first_field(state) };
    let syscall_ptr = unsafe {
        crate::bindings::auparse_find_field(
            state,
            std::ffi::CString::new("syscall")?.as_ptr(),
        )
    };
    if syscall_ptr.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    let syscall = unsafe { std::ffi::CStr::from_ptr(syscall_ptr) };
    unsafe { crate::bindings::auparse_first_field(state) };
    let procname_ptr = unsafe {
        crate::bindings::auparse_find_field(
            state,
            std::ffi::CString::new("exe")?.as_ptr(),
        )
    };
    if procname_ptr.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    let procname = unsafe {
        std::ffi::CStr::from_ptr(crate::bindings::auparse_interpret_field(
            state,
        ))
    };
    unsafe { crate::bindings::auparse_first_field(state) };
    let success_ptr = unsafe {
        crate::bindings::auparse_find_field(
            state,
            std::ffi::CString::new("success")?.as_ptr(),
        )
    };
    if success_ptr.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    let success = unsafe { std::ffi::CStr::from_ptr(success_ptr) };
    unsafe { crate::bindings::auparse_first_field(state) };

    if success.to_string_lossy() != "yes"
    {
        return Err(Box::from("Syscall failed"));
    }

    socket_info.process.auid =
        (auid.to_string_lossy()).parse::<u32>().unwrap_or(0);
    socket_info.process.pid = (pid.to_string_lossy()).parse::<u32>()?;
    socket_info.process.fd = usize::from_str_radix(&fd.to_string_lossy(), 16)?;
    socket_info.process.name = procname.to_string_lossy().to_string();

    let syscall_number = (syscall.to_string_lossy()).parse::<i64>()?;

    match syscall_number
    {
        libc::SYS_bind => socket_info.bind = true,
        libc::SYS_listen => socket_info.listen = true,
        _ =>
        {},
    }

    Ok(())
}

extern "C" fn auparse_callback(
    state: *mut crate::bindings::opaque,
    cb_event_type: crate::bindings::auparse_cb_event_t,
    user_data: *mut std::ffi::c_void,
)
{
    let socket_info = user_data
        as *mut std::collections::HashMap<(u32, usize), BindListenAddress>;
    let mut res = 1;
    if cb_event_type
        != crate::bindings::auparse_cb_event_t_AUPARSE_CB_EVENT_READY
    {
        return;
    }
    unsafe { crate::bindings::auparse_first_record(state) };

    let mut new_entry = BindListenAddress::default();

    while res > 0
    {
        let auparse_type =
            unsafe { crate::bindings::auparse_get_type(state) } as u32;
        match auparse_type
        {
            crate::bindings::AUDIT_SOCKADDR =>
            {
                if auparse_sockaddr(state, &mut new_entry).is_err()
                {
                    return;
                }
            },
            crate::bindings::AUDIT_SYSCALL =>
            {
                if auparse_syscall(state, &mut new_entry).is_err()
                {
                    return;
                }
            },
            _ =>
            {},
        };
        res = unsafe { crate::bindings::auparse_next_record(state) };
    }

    if !new_entry.bind && !new_entry.listen
    {
        return;
    }

    let key = (new_entry.process.pid, new_entry.process.fd);

    let hashmap_opt = unsafe { socket_info.as_mut() };
    if let Some(hashmap) = hashmap_opt
    {
        let bind = new_entry.bind;
        let listen = new_entry.listen;
        let entry = hashmap.entry(key).or_insert(new_entry);
        if bind
        {
            entry.bind = true;
        }
        if listen
        {
            entry.listen = true;
        }
        entry.last_modified = Some(std::time::Instant::now());
    }
}

pub fn auparse_start(
    socket_info: *mut std::collections::HashMap<
        (u32, usize),
        BindListenAddress,
    >,
) -> Result<
    *mut crate::bindings::opaque,
    Box<dyn std::error::Error + Sync + Send>,
>
{
    let state = unsafe {
        crate::bindings::auparse_init(
            crate::bindings::ausource_t_AUSOURCE_FEED,
            std::ptr::null(),
        )
    };
    if state.is_null()
    {
        return Err(Box::new(std::io::Error::last_os_error()));
    }

    unsafe {
        crate::bindings::auparse_add_callback(
            state,
            Some(auparse_callback),
            socket_info as *mut libc::c_void,
            None,
        )
    };

    Ok(state)
}

pub fn auparse_do_line(
    state: *mut crate::bindings::opaque,
    socket_info: &mut std::collections::HashMap<
        (u32, usize),
        BindListenAddress,
    >,
) -> Result<bool, Box<dyn std::error::Error + Sync + Send>>
{
    let mut buf = String::new();
    let res = std::io::stdin().read_line(&mut buf)?;
    if res == 0
    {
        return Ok(false);
    }

    unsafe { crate::bindings::auparse_feed(state, buf.as_ptr() as *const libc::c_char, buf.len()) };
    // cleanup(socket_info);

    Ok(true)
}

pub fn auparse_stop(state: *mut crate::bindings::opaque)
{
    unsafe { crate::bindings::auparse_destroy(state) };
}
