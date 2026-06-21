pub type NotificationMap = std::sync::Arc<
    std::sync::Mutex<
        std::collections::HashMap<
            u32,
            (std::string::String, u16, std::string::String),
        >,
    >,
>;
