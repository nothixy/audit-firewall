pub struct PolkitAuthorization
{
    authority: *mut crate::bindings::PolkitAuthority,
    subject: *mut crate::bindings::PolkitSubject,
}

unsafe impl Sync for PolkitAuthorization
{
}

unsafe impl Send for PolkitAuthorization
{
}

pub fn authenticate(
    authorization: &std::sync::Arc<std::sync::Mutex<PolkitAuthorization>>,
) -> Result<bool, Box<dyn std::error::Error + Sync + Send>>
{
    let action_id = std::ffi::CString::new("org.fedoraproject.FirewallD1.all")?;
    // let authorization_lock = authorization.lock().unwrap();
    let mut error = std::ptr::null_mut();

    let authorization_lock = authorization.lock().unwrap();
    let result = unsafe {
        crate::bindings::polkit_authority_check_authorization_sync(
            authorization_lock.authority,
            authorization_lock.subject,
            action_id.as_ptr(),
            std::ptr::null_mut(),
            crate::bindings::PolkitCheckAuthorizationFlags_POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION,
            std::ptr::null_mut(),
            &raw mut error,
        )
    };

    let authorized = unsafe {
        crate::bindings::polkit_authorization_result_get_is_authorized(result)
    };

    Ok(authorized != 0)
}

pub fn polkit_register_auth()
-> Result<std::sync::Arc<std::sync::Mutex<PolkitAuthorization>>, Box<dyn std::error::Error + Sync + Send>>
{
    let mut error = std::ptr::null_mut();
    let authority = unsafe {
        crate::bindings::polkit_authority_get_sync(
            std::ptr::null_mut(),
            &raw mut error,
        )
    };
    if authority.is_null()
    {
        return Err(Box::from("Could not get authority"));
    }

    let pid = unsafe { libc::getpid() };

    let subject = unsafe {
        crate::bindings::polkit_unix_process_new_for_owner(pid, 0, -1)
    };
    if subject.is_null()
    {
        return Err(Box::from("Could not set unix process"));
    }

    let authorization = PolkitAuthorization {
        authority,
        subject,
    };

    Ok(std::sync::Arc::new(std::sync::Mutex::new(authorization)))
}
