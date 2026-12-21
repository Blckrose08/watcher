fn main() {
    napi_build::setup();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let symbols = [
            "napi_call_function",
            "napi_call_threadsafe_function",
            "napi_create_array",
            "napi_create_external",
            "napi_create_int32",
            "napi_create_object",
            "napi_create_reference",
            "napi_create_string_utf8",
            "napi_create_threadsafe_function",
            "napi_define_properties",
            "napi_delete_reference",
            "napi_get_array_length",
            "napi_get_boolean",
            "napi_get_cb_info",
            "napi_get_element",
            "napi_get_global",
            "napi_get_named_property",
            "napi_get_property_names",
            "napi_get_undefined",
            "napi_get_value_bool",
            "napi_get_value_external",
            "napi_get_value_string_utf8",
            "napi_get_value_uint32",
            "napi_ref_threadsafe_function",
            "napi_release_threadsafe_function",
            "napi_set_named_property",
            "napi_throw_error",
            "napi_unref_threadsafe_function",
        ];
        let mut def = String::from("LIBRARY node.exe\nEXPORTS\n");
        for s in symbols {
            def.push_str(s);
            def.push('\n');
        }
        let def_path = out.join("node.def");
        std::fs::write(&def_path, def).unwrap();
        let lib_path = out.join("node.lib");
        let lib_exe = {
            let mut found = None;
            for base in [
                r"C:\Program Files\Microsoft Visual Studio",
                r"C:\Program Files (x86)\Microsoft Visual Studio",
            ] {
                fn walk(dir: &std::path::Path, depth: usize, found: &mut Option<String>) {
                    if depth > 8 || found.is_some() {
                        return;
                    }
                    if let Ok(entries) = std::fs::read_dir(dir) {
                        for e in entries.flatten() {
                            let path = e.path();
                            if path.is_dir() {
                                walk(&path, depth + 1, found);
                            } else if path.file_name().map(|n| n == "lib.exe").unwrap_or(false)
                                && path.to_string_lossy().contains("Hostx64")
                            {
                                *found = Some(path.to_string_lossy().to_string());
                                return;
                            }
                        }
                    }
                }
                walk(std::path::Path::new(base), 0, &mut found);
                if found.is_some() {
                    break;
                }
            }
            found.unwrap_or_else(|| "lib.exe".to_string())
        };
        let status = std::process::Command::new(lib_exe)
            .arg(format!("/def:{}", def_path.display()))
            .arg(format!("/out:{}", lib_path.display()))
            .arg("/machine:x64")
            .status()
            .expect("lib.exe");
        assert!(status.success());
        println!("cargo:rustc-link-search=native={}", out.display());
        println!("cargo:rustc-link-lib=node");
        println!("cargo:rustc-link-lib=delayimp");
        println!("cargo:rustc-link-arg=/DELAYLOAD:node.exe");
    }
}
