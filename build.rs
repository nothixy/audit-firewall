fn main() {
    // Tell cargo to look for shared libraries in the specified directory
    println!("cargo:rustc-link-search=/usr/lib");

    // Link libraries
    println!("cargo:rustc-link-lib=auparse");
    println!("cargo:rustc-link-lib=audit");
    println!("cargo:rustc-link-lib=dbus-1");
    println!("cargo:rustc-link-lib=polkit-gobject-1");
    println!("cargo:rustc-link-lib=polkit-agent-1");
    println!("cargo:rustc-link-lib=gio-2.0");
    println!("cargo:rustc-link-lib=gobject-2.0");
    println!("cargo:rustc-link-lib=glib-2.0");
}
