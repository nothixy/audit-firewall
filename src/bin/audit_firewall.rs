mod auparse;
mod socket;
mod constants;
mod bindings;

fn print_entry(
    value: &mut auparse::BindListenAddress,
    socket_paths: std::sync::Arc<
        std::sync::Mutex<
            std::collections::HashMap<u32, std::os::unix::net::UnixStream>,
        >,
    >,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let auid = value.process.auid;
    if let Some(socket) = socket_paths.lock().unwrap().get_mut(&auid)
    {
        let mut serializer = flexbuffers::FlexbufferSerializer::new();
        serde::Serialize::serialize(&value, &mut serializer)?;
        let reader = flexbuffers::Reader::get_root(serializer.view())?;
        println!("Data = {}", reader);
        println!("Socket {} = {:?}", auid, socket.peer_addr());
        let buffer_length = reader.buffer().len() as u32;
        socket::write_to_socket(buffer_length.to_be_bytes().as_slice(), socket)?;
        socket::write_to_socket(reader.buffer(), socket)?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let continue_mutex = std::sync::Arc::new(std::sync::Mutex::new(true));
    let continue_mutex_clone = std::sync::Arc::clone(&continue_mutex);
    let socket_paths = std::sync::Arc::new(std::sync::Mutex::new(
        std::collections::HashMap::new(),
    ));

    unsafe { libc::openlog(std::ffi::CString::new("auditfirewalld")?.as_ptr(), 0, libc::LOG_USER) };

    let socket_paths_clone = socket_paths.clone();

    let thread_status = std::thread::spawn(
        move || -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
            let closure = |s: &mut std::os::unix::net::UnixStream| {
                socket::handle_client_connection(s, &socket_paths_clone)
            };
            socket::create_and_read_socket(
                constants::DISPATCHER_SOCKET_PATH,
                continue_mutex_clone,
                &closure,
            )?;
            Ok(())
        },
    );

    let mut socket_info = std::collections::HashMap::<
        (u32, usize),
        auparse::BindListenAddress,
    >::new();
    let state = crate::auparse::auparse_start(&raw mut socket_info)?;
    loop
    {
        let valid = crate::auparse::auparse_do_line(state, &mut socket_info)?;
        if !valid
        {
            break;
        }
        // Iterate and remove some elements
        socket_info.retain(|_, v| {
            let cond = |k: &mut auparse::BindListenAddress| {
                k.listen && k.bind && k.socket.found
            };
            if cond(v)
            {
                let _ = print_entry(v, socket_paths.clone());
            }
            !cond(v)
        });
    }

    std::os::unix::net::UnixStream::connect("/run/audit/firewall.sock")?;

    crate::auparse::auparse_stop(state);

    *continue_mutex.lock().unwrap() = false;

    thread_status.join().map_err(|_| "Could not join")?
}
