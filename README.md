# acd-rs
Rust library for reading and writing Assetto Corsa Data (.acd) files.

[![crates.io](https://img.shields.io/crates/v/acd.svg)](https://crates.io/crates/acd)
[![docs.rs](https://docs.rs/acd/badge.svg)](https://docs.rs/acd)

## Quickstart
First, add [`acd`](https://crates.io/crates/acd) to dependencies:
```sh
cargo add acd
```

Before reading an acd file, you need to get an encryption key for that file
using [`acd::crypt_key`](https://docs.rs/acd/latest/acd/fn.crypt_key.html):
```rs
let file: &str = "data.acd";
let crypt_key: String = acd::crypt_key(file).unwrap();
```

Then, to read the file, use [`acd::read`](https://docs.rs/acd/latest/acd/fn.read.html):
```rs
let entries: Vec<(String, Vec<u8>)> = acd::read(file, &crypt_key).unwrap();
```

To write an acd file, use [`acd::write`](https://docs.rs/acd/latest/acd/fn.write.html):
```rs
let entries: &[(&str, &str)] = &[
  ("filename.txt", "Some text inside filename.txt, inside data.acd"),
];
acd::write(file, entries, &crypt_key).unwrap();
```

If you need to read from or write to a file stream, use
[`acd::load`](https://docs.rs/acd/latest/acd/fn.load.html) or
[`acd::dump`](https://docs.rs/acd/latest/acd/fn.dump.html).

For more information, see the [documentation](https://docs.rs/acd).

## Caveats

* The encryption key for an acd file is generated based on the name of the
  file or, if the file's name starts with `"data"` (case-insensitive), on
  the name of the directory. This means that renaming or moving an acd file
  might make it impossible to decrypt, unless you know the original name.

* Most acd files do not have a signature, so it's usually impossible to
  check whether a given file is actualy an acd file without attempting to
  read it.
