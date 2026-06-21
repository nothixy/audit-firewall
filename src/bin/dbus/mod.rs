#[derive(Clone)]
pub struct DBusState
{
    pub connection:
        std::sync::Arc<std::sync::Mutex<*mut crate::bindings::DBusConnection>>,
    pub sender_lock: std::sync::Arc<std::sync::Mutex<()>>,
}

unsafe impl Sync for DBusState
{
}

unsafe impl Send for DBusState
{
}

impl Drop for DBusState
{
    fn drop(&mut self)
    {
        unsafe {
            crate::bindings::dbus_connection_unref(
                *self.connection.lock().unwrap(),
            );
        }
    }
}

fn dbus_send_firewall_callback(
    response: *mut crate::bindings::DBusMessage,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let args_uninit: std::mem::MaybeUninit<crate::bindings::DBusMessageIter> =
        std::mem::MaybeUninit::<crate::bindings::DBusMessageIter>::uninit();
    let mut args_boxed = Box::pin(args_uninit);
    let args_ptr = args_boxed.as_mut_ptr();

    if unsafe { crate::bindings::dbus_message_iter_init(response, args_ptr) }
        == 0
    {
        return Err(Box::from("Could not parse message"));
    }

    Ok(())
}

fn dbus_send_notification_callback(
    response: *mut crate::bindings::DBusMessage,
    app_name: &str,
    app_port: u16,
    ip_address: std::net::IpAddr,
    notification_map: &crate::types::NotificationMap,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let mut notification_id = 0u32;
    let args_uninit: std::mem::MaybeUninit<crate::bindings::DBusMessageIter> =
        std::mem::MaybeUninit::<crate::bindings::DBusMessageIter>::uninit();
    let mut args_boxed = Box::pin(args_uninit);
    let args_ptr = args_boxed.as_mut_ptr();

    if unsafe { crate::bindings::dbus_message_iter_init(response, args_ptr) }
        == 0
    {
        return Err(Box::from("Could not parse message"));
    }

    loop
    {
        let data_type = unsafe {
            crate::bindings::dbus_message_iter_get_arg_type(args_ptr)
        };
        if data_type == crate::bindings::DBUS_TYPE_UINT32_AS_STRING[0] as i32
        {
            unsafe {
                crate::bindings::dbus_message_iter_get_basic(
                    args_ptr,
                    &raw mut notification_id as *mut libc::c_void,
                )
            };
            notification_map.lock().unwrap().insert(
                notification_id,
                (app_name.to_owned(), app_port, format!("{:?}", ip_address)),
            );
        }
        if unsafe { crate::bindings::dbus_message_iter_next(args_ptr) } == 0
        {
            break;
        }
    }

    Ok(())
}

fn dbus_send_message(
    state: &DBusState,
    message: *mut crate::bindings::DBusMessage,
    callback: impl Fn(
        *mut crate::bindings::DBusMessage,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let error_uninit =
        std::mem::MaybeUninit::<crate::bindings::DBusError>::uninit();
    let mut error_boxed = Box::pin(error_uninit);
    let error_ptr = error_boxed.as_mut_ptr();

    unsafe { crate::bindings::dbus_error_init(error_ptr) };

    // Hold the lock so that other threads may not enter this section
    let sender_lock = state.sender_lock.lock().unwrap();

    let response = unsafe {
        crate::bindings::dbus_connection_send_with_reply_and_block(
            *state.connection.lock().unwrap(),
            message,
            -1,
            error_ptr,
        )
    };

    if response.is_null() || unsafe { crate::bindings::dbus_error_is_set(error_ptr) } != 0
    {
        let error_ref = unsafe { &*error_ptr };
        let error_string = unsafe { std::ffi::CStr::from_ptr(error_ref.name) };
        return Err(Box::from(error_string.to_string_lossy()));
    }

    // This seems to be required for DBus to not set response = NULL at the next iteration
    unsafe {
        crate::bindings::dbus_connection_flush(
            *state.connection.lock().unwrap(),
        )
    };

    callback(response)?;

    unsafe { crate::bindings::dbus_message_unref(response) };

    std::thread::sleep(std::time::Duration::new(1, 0));

    std::mem::drop(sender_lock);

    Ok(())
}

pub fn message_filter_callback(
    message: *mut crate::bindings::DBusMessage,
) -> Result<(i32, u32), Box<dyn std::error::Error + Sync + Send>>
{
    let mut args_uninit =
        std::mem::MaybeUninit::<crate::bindings::DBusMessageIter>::zeroed();
    unsafe {
        libc::memset(args_uninit.as_mut_ptr() as *mut libc::c_void, 0, 56)
    };
    let mut args_boxed = Box::pin(args_uninit);
    let args_ptr = args_boxed.as_mut_ptr();

    let interface = std::ffi::CString::new("org.freedesktop.Notifications")?;
    let sinal_name = std::ffi::CString::new("ActionInvoked")?;

    let mut action_value = std::ptr::null_mut();
    let mut action_opt = None;
    let mut notification_id_opt = None;

    if unsafe {
        crate::bindings::dbus_message_is_signal(
            message,
            interface.as_ptr(),
            sinal_name.as_ptr(),
        )
    } == 0
    {
        return Ok((-1, 0));
    }

    if unsafe { crate::bindings::dbus_message_iter_init(message, args_ptr) }
        == 0
    {
        return Ok((-1, 0));
    }

    loop
    {
        let data_type = unsafe {
            crate::bindings::dbus_message_iter_get_arg_type(args_ptr)
        } as u8;
        match data_type
        {
            val if val == crate::bindings::DBUS_TYPE_UINT32_AS_STRING[0] =>
            {
                let mut notification_value = 0u32;
                unsafe {
                    crate::bindings::dbus_message_iter_get_basic(
                        args_ptr,
                        &raw mut notification_value as *mut libc::c_void,
                    )
                };
                notification_id_opt = Some(notification_value);
            },
            val if val == crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] =>
            {
                unsafe {
                    crate::bindings::dbus_message_iter_get_basic(
                        args_ptr,
                        &raw mut action_value as *mut libc::c_void,
                    )
                };
                let action_value_readable =
                    unsafe { std::ffi::CStr::from_ptr(action_value) };
                action_opt = Some(action_value_readable.to_string_lossy());
            },
            _ =>
            {
                continue;
            },
        }
        if unsafe { crate::bindings::dbus_message_iter_next(args_ptr) } == 0
        {
            break;
        }
    }

    if let Some(action) = action_opt.as_ref()
        && let Some(notification_id) = notification_id_opt
    {
        return Ok((action.parse::<i32>()?, notification_id));
    }

    Ok((-1, 0))
}

fn dbus_format_firewall_allow(
    port: u16,
) -> Result<
    *mut crate::bindings::DBusMessage,
    Box<dyn std::error::Error + Sync + Send>,
>
{
    let mut args_uninit =
        std::mem::MaybeUninit::<crate::bindings::DBusMessageIter>::zeroed();
    unsafe {
        libc::memset(args_uninit.as_mut_ptr() as *mut libc::c_void, 0, 56)
    };
    let mut args_boxed = Box::pin(args_uninit);
    let args_ptr = args_boxed.as_mut_ptr();
    let timeout = 0i32;
    let zone = std::ffi::CString::new("public")?;
    let port_str = std::ffi::CString::new(format!("{}", port))?;
    let protocol = std::ffi::CString::new("tcp")?;
    let mut error;

    let message = unsafe {
        crate::bindings::dbus_message_new_method_call(
            std::ffi::CString::new("org.fedoraproject.FirewallD1")?.as_ptr(),
            std::ffi::CString::new("/org/fedoraproject/FirewallD1")?.as_ptr(),
            std::ffi::CString::new("org.fedoraproject.FirewallD1.zone")?
                .as_ptr(),
            std::ffi::CString::new("addPort")?.as_ptr(),
        )
    };
    if message.is_null()
    {
        return Err(Box::from("Message is null"));
    }

    unsafe {
        crate::bindings::dbus_message_iter_init_append(message, args_ptr)
    };
    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
            &raw const zone as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
            &raw const port_str as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
            &raw const protocol as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_INT32_AS_STRING[0] as i32,
            &raw const timeout as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    Ok(message)
}

fn dbus_allow_through_firewall(
    system_state: &DBusState,
    notification_id: u32,
    notification_map: &crate::types::NotificationMap,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let message = dbus_format_firewall_allow(
        notification_map.lock().unwrap().get(&notification_id).ok_or("Can't find notification")?.1,
    )?;

    dbus_send_message(system_state, message, dbus_send_firewall_callback)?;

    Ok(())
}

pub fn dbus_listen_for_message(
    session_state: &DBusState,
    system_state: &DBusState,
    notification_map: &crate::types::NotificationMap,
    auth_info: &std::sync::Arc<std::sync::Mutex<crate::polkit::PolkitAuthorization>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    std::thread::scope(|f| -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
        loop
        {
            std::thread::sleep(std::time::Duration::new(0, 100000000));
            if unsafe {
                crate::bindings::dbus_connection_read_write_dispatch(
                    *session_state.connection.lock().unwrap(),
                    10,
                )
            } == 0
            {
                continue;
            }
            let response = unsafe {
                crate::bindings::dbus_connection_pop_message(
                    *session_state.connection.lock().unwrap(),
                )
            };
            if response.is_null()
            {
                continue;
            }
            let (action_to_do, notification_id) =
                message_filter_callback(response)?;
            unsafe { crate::bindings::dbus_message_unref(response) };

            if action_to_do == 1
            {
                f.spawn(move || {
                    let result_res =
                        crate::polkit::authenticate(auth_info);
                    if let Ok(result) = result_res && result
                    {
                        // Authorize this connection
                        let res = dbus_allow_through_firewall(
                            system_state,
                            notification_id,
                            notification_map,
                        );
                        if let Err(e) = res {
                            println!("Error : {:?}", e);
                        }
                    }
                });
            }
        }
    })?;
    Ok(())
}

pub fn dbus_init(
    bus_type: crate::bindings::DBusBusType,
) -> Result<DBusState, Box<dyn std::error::Error + Sync + Send>>
{
    let match_rule = "type='signal',interface='org.freedesktop.Notifications',\
                      member='ActionInvoked',path='/org/freedesktop/\
                      Notifications'";
    let error_uninit =
        std::mem::MaybeUninit::<crate::bindings::DBusError>::uninit();

    let mut error_boxed = Box::pin(error_uninit);
    let error_ptr = error_boxed.as_mut_ptr();

    unsafe { crate::bindings::dbus_error_init(error_ptr) };

    let connection = unsafe {
        crate::bindings::dbus_bus_get(bus_type, std::ptr::null_mut())
    };
    if unsafe { crate::bindings::dbus_error_is_set(error_ptr) } != 0
        || connection.is_null()
    {
        return Err(Box::from("This does not work"));
    };

    if bus_type == crate::bindings::DBusBusType_DBUS_BUS_SESSION
    {
        unsafe {
            crate::bindings::dbus_bus_add_match(
                connection,
                std::ffi::CString::new(match_rule)?.as_ptr(),
                error_ptr,
            )
        };
        if unsafe { crate::bindings::dbus_error_is_set(error_ptr) } != 0
        {
            return Err(Box::from("This does not work"));
        };

        unsafe { crate::bindings::dbus_connection_flush(connection) };
    }

    Ok(DBusState {
        connection: std::sync::Arc::new(std::sync::Mutex::new(connection)),
        sender_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
    })
}

fn dbus_format_notification(
    title: &str,
    body: &str,
) -> Result<
    *mut crate::bindings::DBusMessage,
    Box<dyn std::error::Error + Sync + Send>,
>
{
    let mut args_uninit =
        std::mem::MaybeUninit::<crate::bindings::DBusMessageIter>::zeroed();
    unsafe {
        libc::memset(args_uninit.as_mut_ptr() as *mut libc::c_void, 0, 56)
    };
    let mut args_boxed = Box::pin(args_uninit);
    let args_ptr = args_boxed.as_mut_ptr();
    let mut array1_uninit =
        std::mem::MaybeUninit::<crate::bindings::DBusMessageIter>::zeroed();
    unsafe {
        libc::memset(array1_uninit.as_mut_ptr() as *mut libc::c_void, 0, 56)
    };
    let mut array1_boxed = Box::pin(array1_uninit);
    let array1_ptr = array1_boxed.as_mut_ptr();
    let id = 0u32;
    let timeout = -1i32;
    let app_name = std::ffi::CString::new("FirewallD")?;
    let app_name_ptr = app_name.as_ptr();
    let app_icon = std::ffi::CString::new("preferences-security-firewall")?;
    let button1_label_value = std::ffi::CString::new("Allow")?;
    let button1_action_value = std::ffi::CString::new("1")?;
    let button2_label_value = std::ffi::CString::new("Deny")?;
    let button2_action_value = std::ffi::CString::new("-1")?;
    let title_cstr = std::ffi::CString::new(title)?;
    let body_cstr = std::ffi::CString::new(body)?;
    let mut error;

    let message = unsafe {
        crate::bindings::dbus_message_new_method_call(
            std::ffi::CString::new("org.freedesktop.Notifications")?.as_ptr(),
            std::ffi::CString::new("/org/freedesktop/Notifications")?.as_ptr(),
            std::ffi::CString::new("org.freedesktop.Notifications")?.as_ptr(),
            std::ffi::CString::new("Notify")?.as_ptr(),
        )
    };
    if message.is_null()
    {
        return Err(Box::from("Message is null"));
    }

    unsafe {
        crate::bindings::dbus_message_iter_init_append(message, args_ptr)
    };

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
            &raw const app_name_ptr as *const libc::c_char
                as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_UINT32_AS_STRING[0] as i32,
            &raw const id as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
            &raw const app_icon as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
            &raw const title_cstr as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
            &raw const body_cstr as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_open_container(
            args_ptr,
            crate::bindings::DBUS_TYPE_ARRAY_AS_STRING[0] as i32,
            std::ffi::CString::new(
                &crate::bindings::DBUS_TYPE_STRING_AS_STRING[0..1],
            )?
            .as_ptr(),
            array1_ptr,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not open container"));
    }

    for str in [
        button1_action_value,
        button1_label_value,
        button2_action_value,
        button2_label_value,
    ]
    {
        error = unsafe {
            crate::bindings::dbus_message_iter_append_basic(
                array1_ptr,
                crate::bindings::DBUS_TYPE_STRING_AS_STRING[0] as i32,
                &raw const str as *const libc::c_void,
            )
        };
        if error == 0
        {
            unsafe {
                crate::bindings::dbus_message_iter_close_container(
                    args_ptr, array1_ptr,
                )
            };
            return Err(Box::from("Could not append arg"));
        }
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_close_container(args_ptr, array1_ptr)
    };
    if error == 0
    {
        return Err(Box::from("Could not close container"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_open_container(
            args_ptr,
            crate::bindings::DBUS_TYPE_ARRAY_AS_STRING[0] as i32,
            std::ffi::CString::new([
                crate::bindings::DBUS_DICT_ENTRY_BEGIN_CHAR_AS_STRING[0],
                crate::bindings::DBUS_TYPE_STRING_AS_STRING[0],
                crate::bindings::DBUS_TYPE_VARIANT_AS_STRING[0],
                crate::bindings::DBUS_DICT_ENTRY_END_CHAR_AS_STRING[0],
            ])?
            .as_ptr(),
            array1_ptr,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not open container"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_close_container(args_ptr, array1_ptr)
    };
    if error == 0
    {
        return Err(Box::from("Could not close container"));
    }

    error = unsafe {
        crate::bindings::dbus_message_iter_append_basic(
            args_ptr,
            crate::bindings::DBUS_TYPE_INT32_AS_STRING[0] as i32,
            &raw const timeout as *const libc::c_void,
        )
    };
    if error == 0
    {
        return Err(Box::from("Could not append arg"));
    }

    Ok(message)
}

pub fn dbus_print_notification(
    state: &DBusState,
    app_name: &str,
    app_port: u16,
    ip_address: std::net::IpAddr,
    notification_map: &crate::types::NotificationMap,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
{
    let body_str = format!(
        "Application {} requests access to open port {} over {}",
        app_name,
        app_port,
        if ip_address.is_ipv4() { "IPv4" } else { "IPv6" }
    );
    let message = dbus_format_notification("Firewall request", &body_str)?;

    let closure = |message: *mut crate::bindings::DBusMessage| {
        dbus_send_notification_callback(
            message,
            app_name,
            app_port,
            ip_address,
            notification_map,
        )
    };
    dbus_send_message(state, message, closure)?;

    Ok(())
}
