# acd-rs
Rust library for reading and writing Assetto Corsa Data (.acd) files.

[![crates.io](https://img.shields.io/crates/v/acd.svg)](https://crates.io/crates/acd)
[![docs.rs](https://docs.rs/acd/badge.svg)](https://docs.rs/acd)

## Quickstart
First, add acd-rs as a dependency:
```sh
cargo add --git https://github.com/philippkosarev/acd-rs
```

Reading an acd file:
```rs
let file: &str = "data.acd";
let crypt_key: String = acd::crypt_key(file).unwrap();

let entries: Vec<(String, Vec<u8>)> = acd::read(file, &crypt_key).unwrap();
```

Writing an acd file:
```rs
let file: &str = "data.acd";
let crypt_key: String = acd::crypt_key(file).unwrap();

let entries: &[(&str, &str)] = &[
  ("filename.txt", "Some text inside filename.txt, inside data.acd"),
];
acd::write(file, entries, &crypt_key).unwrap();
```
