use std::io::Read;

mod auparse;
mod bindings;
mod constants;
mod dbus;
mod polkit;
mod socket;
mod types;

fn new_socket_callback(
    mut stream: &mut std::os::unix::net::UnixStream,
    dbus_state: &dbus::DBusState,
    notification_map: &types::NotificationMap,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    println!("Socket connect");
    let _ = std::thread::scope(
        |s| -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
            loop
            {
                let mut length_buf = [0u8; 4];
                if std::io::Read::read(&mut stream, &mut length_buf)? == 0
                {
                    return Ok(());
                }
                let length = u32::from_be_bytes(length_buf);
                let mut value = [0u8; 1024];
                let mut handle =
                    std::io::Read::take(&mut stream, length as u64);
                let read_count = handle.read(&mut value)?;
                println!("Received data");
                if read_count != length as usize
                {
                    return Err(Box::from("Could not read correct amount"));
                }
                let value_limited = &value.as_slice()[..(length as usize)];
                let root = flexbuffers::Reader::get_root(value_limited)?;
                let data =
            <auparse::BindListenAddress as serde::Deserialize>::deserialize(
                root,
            )?;
                let ip_address =
                    data.socket.address.ok_or("Invalid address")?;
                s.spawn(move || {
                    let _ = crate::dbus::dbus_print_notification(
                        dbus_state,
                        data.process.name.as_str(),
                        data.socket.port,
                        ip_address,
                        notification_map,
                    );
                });
            }
        },
    );
    Ok(())
}

fn inform_dispatcher(
    socket_path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let mut dispatcher_socket = std::os::unix::net::UnixStream::connect(
        constants::DISPATCHER_SOCKET_PATH,
    )?;

    let uid = unsafe { libc::getuid() };
    let uid_bytes = uid.to_be_bytes();
    let uid_slice = uid_bytes.as_slice();
    let socket_path_bytes = socket_path.to_string_lossy() + "\n";
    let socket_path_slice = socket_path_bytes.as_bytes();
    let concatenated = [uid_slice, socket_path_slice].concat();
    socket::write_to_socket(&concatenated, &mut dispatcher_socket)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let continue_mutex = std::sync::Arc::new(std::sync::Mutex::new(true));
    let xdg_runtime_dir_path = std::env::var("XDG_RUNTIME_DIR")?;
    let socket_path =
        std::path::Path::new(&xdg_runtime_dir_path).join("audit.sock");

    let socket_path_clone = socket_path.clone();

    let auth_info = polkit::polkit_register_auth()?;

    let notification_map = std::sync::Arc::new(std::sync::Mutex::new(
        std::collections::HashMap::new(),
    ));
    let notification_map_clone = notification_map.clone();

    let dbus_session_state =
        dbus::dbus_init(crate::bindings::DBusBusType_DBUS_BUS_SESSION)?;
    let dbus_session_state_clone = dbus_session_state.clone();

    let dbus_system_state =
        dbus::dbus_init(crate::bindings::DBusBusType_DBUS_BUS_SYSTEM)?;

    let dbus_listen_thread = std::thread::spawn(
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            crate::dbus::dbus_listen_for_message(
                &dbus_session_state_clone,
                &dbus_system_state,
                &notification_map.clone(),
                &auth_info,
            )
        },
    );

    let client_socket_thread = std::thread::spawn(
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let closure = |s: &mut std::os::unix::net::UnixStream| {
                new_socket_callback(
                    s,
                    &dbus_session_state,
                    &notification_map_clone.clone(),
                )
            };
            socket::create_and_read_socket(
                &socket_path,
                continue_mutex,
                &closure,
            )
        },
    );

    inform_dispatcher(&socket_path_clone)?;

    let socket_thread_status =
        client_socket_thread.join().map_err(|_| "Could not join thread")?;
    socket_thread_status?;

    let dbus_listen_thread_status =
        dbus_listen_thread.join().map_err(|_| "Could not join thread")?;
    dbus_listen_thread_status?;

    Ok(())
}
