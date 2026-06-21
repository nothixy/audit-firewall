#[allow(unused)] // This is a false positive
pub fn handle_client_connection(
    mut stream: &mut std::os::unix::net::UnixStream,
    socket_paths: &std::sync::Arc<
        std::sync::Mutex<
            std::collections::HashMap<u32, std::os::unix::net::UnixStream>,
        >,
    >,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let mut path = String::new();
    let mut uid_buf = [0u8; 4];
    stream.set_read_timeout(Some(std::time::Duration::new(1, 0)))?;
    std::io::Read::read_exact(&mut stream, &mut uid_buf)?;
    std::io::Read::read_to_string(&mut stream, &mut path)?;
    let path_without_newline = path.trim_end_matches("\n");
    let uid: u32 = u32::from_be_bytes(uid_buf);
    let file_uid = std::os::linux::fs::MetadataExt::st_uid(&std::fs::metadata(
        path_without_newline,
    )?);
    // Check if file is owned by correct UID, otherwise this could be a security issue
    if file_uid == uid
    {
        let socket =
            std::os::unix::net::UnixStream::connect(path_without_newline)?;
        socket_paths.lock().unwrap().insert(uid, socket);
    }
    unsafe { libc::syslog(libc::LOG_INFO, std::ffi::CString::new(format!("Successfully received connection from UID {}", uid))?.as_ptr()) };
    // println!("Successfully received connection from UID {}", uid);
    Ok(())
}

pub fn create_and_read_socket<
    T: AsRef<std::ffi::OsStr>,
    F: Fn(
            &mut std::os::unix::net::UnixStream,
        ) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
        + Sync
        + Send,
>(
    path: T,
    continue_mutex: std::sync::Arc<std::sync::Mutex<bool>>,
    callback: &F,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let socket_path = std::path::Path::new(&path);
    if socket_path.exists()
    {
        std::fs::remove_file(socket_path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(socket_path)?;
    std::fs::set_permissions(
        socket_path,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(
            0o777,
        ),
    )?;
    std::thread::scope(
        move |s| -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
            for stream in listener.incoming()
            {
                unsafe { libc::syslog(libc::LOG_INFO, std::ffi::CString::new("Incoming stream")?.as_ptr()) };
                if !*continue_mutex.lock().unwrap()
                {
                    return Ok(());
                }

                if let Ok(mut real_stream) = stream
                {
                    s.spawn(move || callback(&mut real_stream));
                }
                else
                {
                    break;
                }
            }
            Ok(())
        },
    )?;
    Ok(())
}

pub fn write_to_socket(
    data: &[u8],
    stream: &mut std::os::unix::net::UnixStream,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    std::io::Write::write(stream, data)?;
    Ok(())
}
