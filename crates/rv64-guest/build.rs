use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rerun-if-env-changed=JETH_GUEST_LAYOUT");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("none") {
        return;
    }

    let profile = env::var("JETH_GUEST_LAYOUT").expect(
        "JETH_GUEST_LAYOUT is required; supply binary-jolt-recursion's ethblock_memory JSON",
    );
    let layout: serde_json::Value =
        serde_json::from_str(&profile).expect("JETH_GUEST_LAYOUT must contain JSON");
    let mut constants = String::new();
    for name in [
        "advice_start",
        "advice_length",
        "output_start",
        "output_size",
        "heap_capacity",
        "stack_size",
        "stack_canary_size",
        "ram_start",
    ] {
        let value = layout[name]
            .as_u64()
            .unwrap_or_else(|| panic!("JETH_GUEST_LAYOUT requires unsigned integer {name}"));
        println!("cargo:rustc-link-arg=--defsym=__jeth_{name}={value}");
        if matches!(
            name,
            "advice_start" | "advice_length" | "output_start" | "output_size" | "heap_capacity"
        ) {
            constants.push_str(&format!(
                "const {}: usize = {value};\n",
                name.to_uppercase()
            ));
        }
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR"));
    fs::write(out.join("block_layout.rs"), constants).expect("write guest layout constants");
}
