//! Library for reading and writing Assetto Corsa Data (.acd) files.
//!
//! # Quickstart
//! First, add [`acd`](https://crates.io/crates/acd) to dependencies:
//! ```sh
//! cargo add acd
//! ```
//!
//! Then, you may [`read`] or [`write`](write()) an acd file like so:
//! ```
//! let file: &str = "data.acd";
//!
//! // Before reading or writing an acd file, you need to get the encryption
//! // key for that file
//! let crypt_key: String = acd::crypt_key(file).unwrap();
//!
//! # std::env::set_current_dir(std::env::temp_dir());
//! // Writing a simple acd file
//! let entries: &[(&str, &str)] = &[
//!   ("filename.txt", "Some text inside filename.txt, inside data.acd"),
//! ];
//! acd::write(file, entries, &crypt_key).unwrap();
//!
//! // Reading the written acd file
//! let entries: Vec<(String, Vec<u8>)> = acd::read(file, &crypt_key).unwrap();
//! ```
//!
//! If you need to read from or write to a file stream, use [`load`] or [`dump`].
//!
//! # Caveats
//!
//! - The encryption key for an acd file is generated based on the name of the
//!   file or, if the file's name starts with `"data"` (case-insensitive), on
//!   the name of the directory. This means that renaming or moving an acd file
//!   might make it impossible to decrypt, unless you know the original name.
//!
//! - Most acd files do not have a signature, so it's usually impossible to
//!   check whether a given file is actualy an acd file without attempting to
//!   read it.


use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::fs::File;
use std::io::{
  Write, Read,
  Result as IoResult,
  Error as IoError,
  ErrorKind::{InvalidData, InvalidInput, UnexpectedEof},
};

use os_str_bytes::OsStrBytesExt;


/// Writes the base-10 representation of a u8 to `dst` and returns how many
/// bytes were written.
fn u8toa(mut num: u8, dst: &mut [u8]) -> u8 {
  if num == 0 {
    dst[0] = b'0';
    return 1;
  };
  let n_digits: u8 = 1 + num.ilog10() as u8;
  assert!(dst.len() >= n_digits as usize);
  for i in 0..n_digits {
    let exponent = 10u8.pow((n_digits - i - 1) as u32);
    let digit = num / exponent;
    num -= digit * exponent;
    dst[i as usize] = b'0' + digit;
  }
  n_digits
}


/// Returns the normalised form of a given path.
///
/// # Errors
/// This function will return an error in the following situations, but is not
/// limited to just these cases:
/// - If `path` is syntactically invalid; in particular, if it is empty.
/// - If getting the [current directory](std::env::current_dir) fails.
fn normalise_path<P: AsRef<Path>>(path: P) -> IoResult<PathBuf> {
  let path: &Path = path.as_ref();
  let mut path: PathBuf = match path.has_root() {
    true => path.to_owned(),
    false => std::path::absolute(path)?,
  };
  let mut opt_names: Vec<Option<OsString>> = Vec::new();
  loop {
    if let Ok(canonical) = path.canonicalize() {
      path = canonical;
      break;
    }
    let opt_name: Option<OsString> = path.file_name().map(|s| s.to_owned());
    if path.pop() {
      opt_names.push(opt_name);
    } else {
      break;
    }
  }
  for opt_name in opt_names.iter().rev() {
    if let Some(name) = opt_name {
      path.push(name);
    } else {
      path.pop();
    }
  }
  Ok(path)
}


/// Returns the relevant path component from which the acd encryption key
/// should be generated.
///
/// # Errors
/// This function will return an error in the following situations, but is not
/// limited to just these cases:
/// - If `path` is syntactically invalid; in particular, if it is empty.
/// - If getting the [current directory](std::env::current_dir) fails.
fn path_component_for_crypt_key<P: AsRef<Path>>(path: P) -> IoResult<OsString> {
  let path: PathBuf = normalise_path(path.as_ref())?;
  let Some(name) = path.file_name() else {
    // After normalise_path, this branch should only be reached if the path
    // leads to the root directory, so we can just return "/" (or "C:\")
    return Ok(path.into_os_string());
  };
  let mut name: OsString = name.to_owned();
  name.make_ascii_lowercase();
  if !name.starts_with("data") {
    return Ok(name);
  }
  let Some(parent) = path.parent() else {
    return Ok(name);
  };
  let Some(parent_name) = parent.file_name() else {
    return Ok(name);
  };
  let mut parent_name: OsString = parent_name.to_owned();
  parent_name.make_ascii_lowercase();
  Ok(parent_name)
}


/// Creates a new encryption key for an acd file.
///
/// This function accesses the filesystem to get the normalised form of the
/// given path.
///
/// # Errors
/// This function will return an error in the following situations, but is not
/// limited to just these cases:
/// - If `path` is syntactically invalid; in particular, if it is empty.
/// - If getting the [current directory](std::env::current_dir) fails.
pub fn crypt_key<P: AsRef<Path>>(path: P) -> IoResult<String> {
  let name = path_component_for_crypt_key(path.as_ref())?.into_encoded_bytes();
  let name_len = name.len();
  let mut n: u8;
  let parts: [u8; 8] = [
    // 1
    name.iter().fold(0u8, |sum, &n| sum.wrapping_add(n)),
    // 2
    { n = 0;
      for i in (0 .. name_len-1).step_by(2) {
        n = n.wrapping_mul(name[i]).wrapping_sub(name[i + 1]);
      } n },
    // 3
    { let mut n: i32 = 0; // this one has to be i32 because otherwise we get
                          // the wrong result on division
      for i in (1 .. name_len.wrapping_sub(3) % name_len).step_by(3) {
        n = n.wrapping_mul(name[i] as i32);
        n = n.wrapping_div(name[i + 1] as i32 + 27);
        n = n.wrapping_sub(27i32.wrapping_add(name[i - 1] as i32));
      } n as u8 },
    // 4
    { n = 131;
      for byte in name.iter().skip(1) {
        n = n.wrapping_sub(*byte);
      } n },
    // 5
    { n = 66;
      for i in (1 .. name_len.saturating_sub(4)).step_by(4) {
        n = n.wrapping_mul(
          name[i].wrapping_add(15)
                 .wrapping_mul(name[i-1].wrapping_add(15))
        ).wrapping_add(22);
      } n },
    // 6
    { n = 101;
      for i in (0 .. name_len.saturating_sub(2)).step_by(2) {
        n = n.wrapping_sub(name[i]);
      } n },
    // 7
    { n = 171;
      for i in (0 .. name_len.saturating_sub(2)).step_by(2) {
        n = n.wrapping_rem(name[i]);
      } n },
    // 8
    { n = 171;
      for i in 0 .. name_len-1 {
        n = n / name[i] + name[i + 1];
      } n },
  ];
  // Assemling key
  let mut crypt_key: Vec<u8> = Vec::with_capacity(3 * 8 + 7);
  let mut buf = [0u8; 3];
  for i in 0 .. parts.len()-1 {
    let len = u8toa(parts[i], &mut buf) as usize;
    crypt_key.extend(&buf[..len]);
    crypt_key.push(b'-');
  }
  let len = u8toa(parts[parts.len() - 1], &mut buf) as usize;
  crypt_key.extend(&buf[..len]);
  let crypt_key = unsafe {
    String::from_utf8_unchecked(crypt_key)
  };
  Ok(crypt_key)
}


macro_rules! do_crypt {
  ($data:expr, $crypt_key:expr, $method:tt) => {{
    let crypt_key: &[u8] = $crypt_key.as_bytes();
    let crypt_key_len: usize = crypt_key.len();
    let mut n: usize = 0;
    for byte in $data.iter_mut() {
      *byte = byte.$method(crypt_key[n]);
      n = n.saturating_add(1) % crypt_key_len;
    }
  }};
}


fn encrypt(data: &mut Vec<u8>, crypt_key: &str) {
  do_crypt!(data, crypt_key, wrapping_add);
  let mut buf = vec![0u8; data.len() * 4];
  for (i, byte) in data.iter_mut().enumerate() {
    buf[i * 4] = *byte;
  }
  *data = buf;
}


fn decrypt(data: &mut Vec<u8>, crypt_key: &str) {
  let data_len = data.len() / 4;
  for i in 1..data_len {
    data[i] = data[i * 4];
  }
  data.truncate(data_len);
  do_crypt!(data, crypt_key, wrapping_sub);
}


/// Serialises a sequence of [`tuple`]s containing a name and some data
/// associated with that name `(&str, &[u8])` to an acd file stream.
///
/// # Errors
/// This function will return an error in the following situations:
/// - If [writing](Write::write_all) to the file stream fails.
/// - If an entry's name or data is longer than [`u32::MAX`] bytes. This is a
///   limitation of the file format.
pub fn dump<'a, F, C, CK, CV, K>(
  stream: &mut F,
  entries: C,
  crypt_key: K,
) -> IoResult<()>
where
  F: Write,
  C: IntoIterator<Item = &'a (CK, CV)>,
  CK: AsRef<str> + 'a,
  CV: AsRef<[u8]> + 'a,
  K: AsRef<str>,
{
  for (name, data) in entries.into_iter() {
    // Writing entry name
    let name = name.as_ref().as_bytes();
    let Ok(name_len) = u32::try_from(name.len()) else {
      return Err(IoError::new(
        InvalidInput, "Entry name is longer than 4294967295 bytes",
      ));
    };
    let name_len = name_len.to_le_bytes();
    stream.write_all(&name_len)?;
    stream.write_all(name)?;
    // Writing entry data
    let data = data.as_ref();
    let Ok(data_len) = u32::try_from(data.len()) else {
      return Err(IoError::new(
        InvalidInput, "Entry data is longer than 4294967295 bytes",
      ));
    };
    let data_len = data_len.to_le_bytes();
    stream.write_all(&data_len)?;
    let mut data = Vec::from(data);
    encrypt(&mut data, crypt_key.as_ref());
    stream.write_all(&data)?;
  }
  Ok(())
}


/// Deserialises an acd file stream to a [`Vec`] of [`tuple`]s containing a
/// name and some data associated with that name `(&str, &[u8])`.
///
/// # Errors
/// This function will return an error in the following situations:
/// - If [reading](Read::read_exact) the file stream fails.
/// - If the name of an entry is not valid utf-8.
pub fn load<F, K>(
  stream: &mut F,
  crypt_key: K,
) -> IoResult<Vec<(String, Vec<u8>)>>
where
  F: Read,
  K: AsRef<str>,
{
  let crypt_key = crypt_key.as_ref();
  let mut entries = Vec::new();
  loop {
    // Reading entry name
    let mut name_len = [0u8; 4];
    if let Err(err) = stream.read_exact(&mut name_len) {
      if err.kind() == UnexpectedEof {
        break;
      } else {
        return Err(err);
      }
    }
    let name_len = u32::from_le_bytes(name_len) as usize;
    let mut name_buf = vec![0u8; name_len];
    stream.read_exact(&mut name_buf)?;
    let name_string = match String::from_utf8(name_buf) {
      Ok(v) => v,
      Err(_) => {
        return Err(IoError::new(
          InvalidData, "Entry name is not valid utf-8",
        ));
      },
    };
    // Reading entry data
    let mut data_len = [0u8; 4];
    stream.read_exact(&mut data_len)?;
    let data_len = u32::from_le_bytes(data_len) as usize;
    let mut data_buf = vec![0u8; data_len * 4];
    stream.read_exact(&mut data_buf)?;
    decrypt(&mut data_buf, crypt_key);
    entries.push((name_string, data_buf));
  }
  Ok(entries)
}


/// Serialises a sequence of [`tuple`]s containing a name and some data
/// associated with that name `(&str, &[u8])` to an acd file stream.
///
/// # Errors
/// This function will return an error in the following situations:
/// - If [creating](File::create) the file fails.
/// - If [`dump`]ing to the created file fails.
pub fn write<'a, P, C, CK, CV, K>(
  path: P,
  entries: C,
  crypt_key: K,
) -> IoResult<()>
where
  P: AsRef<Path>,
  C: IntoIterator<Item = &'a (CK, CV)>,
  CK: AsRef<str> + 'a,
  CV: AsRef<[u8]> + 'a,
  K: AsRef<str>,
{
  let mut file = File::create(path.as_ref())?;
  dump(&mut file, entries, crypt_key.as_ref())
}


/// Deserialises an acd file to a [`Vec`] of [`tuple`]s containing a name and
/// some data associated with that name `(&str, &[u8])`.
///
/// # Errors
/// This function will return an error in the following situations:
/// - If [opening](File::open) the file stream fails.
/// - If [loading](load) the opened file stream fails.
pub fn read<P, K>(
  path: P,
  crypt_key: K,
) -> IoResult<Vec<(String, Vec<u8>)>>
where
  P: AsRef<Path>,
  K: AsRef<str>,
{
  let mut file = File::open(path.as_ref())?;
  load(&mut file, crypt_key.as_ref())
}


#[cfg(test)]
mod tests {
  use std::env;
  use std::path::PathBuf;
  use std::io::Cursor;

  use super as acd;

  const TEST_CRYPT_KEY: &str = "192-45-0-55-66-241-55-117";

  macro_rules! joinpath {
    ($lhs:expr, $rhs:expr) => {
      constcat::concat!($lhs, std::path::MAIN_SEPARATOR_STR, $rhs)
    };
    ($lhs:expr, $rhs:expr, $($m:expr)*) => {
      joinpath!(joinpath!($lhs, $rhs), $($m)*)
    };
  }

  #[test]
  fn test_u8toa() {
    let buf = &mut [0u8; 3];
    let mut n_digits;

    n_digits = acd::u8toa(5, buf);
    assert_eq!(buf, b"5\0\0");
    assert_eq!(n_digits, 1);

    n_digits = acd::u8toa(32, buf);
    assert_eq!(buf, b"32\0");
    assert_eq!(n_digits, 2);

    n_digits = acd::u8toa(255, buf);
    assert_eq!(buf, b"255");
    assert_eq!(n_digits, 3);
  }

  #[test]
  fn test_crypt_key_generation() {
    const FILE_TO_KEY: &[(&str, &str)] = &[
      (joinpath!(".", "bc", "test"),       TEST_CRYPT_KEY),
      (joinpath!("a", "testing"),          "254-7-113-249-206-21-55-104"),
      (joinpath!("..", "def", "t"),        "116-0-0-131-66-101-171-171"),
      (joinpath!("..", "def", "tes"),      "76-155-0-171-66-241-55-116"),
      (joinpath!("ghij", "\u{1F3CE}"),     "172-161-0-199-66-117-171-143"),
      (joinpath!("klmno", "data"),         "33-150-122-205-66-141-64-112"),
      (joinpath!("pqrstu", "data.acd"),    "175-71-117-68-22-131-59-118"),
      (joinpath!("vwxyz", "DAtAbaNAnA$"),  "88-191-111-161-66-119-53-123"),
      ("ks_nissan_gtr",                    "117-109-203-121-54-234-64-115"),
      (joinpath!("abarth500", "data.acd"), "7-248-6-221-246-250-21-49"),
    ];
    for (path, expected_key) in FILE_TO_KEY {
      let generated_key = acd::crypt_key(path).unwrap();
      println!("{path:?}: expecting: {expected_key}, got: {generated_key}");
      assert_eq!(*expected_key, generated_key);
    }
  }

  #[test]
  fn test_encryption_and_decryption() {
    const PLAIN_DATA: &[u8] = b"Lorem ipsum dolor sit amet";
    const ENCRYPTED_DATA: &[u8] = &[
      125, 0,0,0, 168, 0,0,0, 164, 0,0,0, 146, 0,0,0, 161, 0,0,0, // Lorem
      85, 0,0,0, // space
      150, 0,0,0, 160, 0,0,0, 160, 0,0,0, 170, 0,0,0, 162, 0,0,0, // ipsum
      77, 0,0,0, // space
      154, 0,0,0, 165, 0,0,0, 153, 0,0,0, 161, 0,0,0, 166, 0,0,0, // dolor
      81, 0,0,0, // space
      160, 0,0,0, 158, 0,0,0, 169, 0,0,0, // sit
      77, 0,0,0, // space
      146, 0,0,0, 158, 0,0,0, 156, 0,0,0, 165, 0,0,0, // amet
    ];
    let mut buf = Vec::from(PLAIN_DATA);
    acd::encrypt(&mut buf, TEST_CRYPT_KEY);
    assert_eq!(ENCRYPTED_DATA, buf);
    acd::decrypt(&mut buf, TEST_CRYPT_KEY);
    assert_eq!(PLAIN_DATA, buf);
  }

  #[test]
  fn test_dumping_and_loading() {
    const PLAIN_DATA: &[(&str, &[u8])] = &[("Lorem ipsum", b"dolor sit amet")];
    const EXPECTED_DUMPED_DATA: &[u8] = &[
      11, 0,0,0, // name len
      76, 111, 114, 101, 109, 32, 105, 112, 115, 117, 109, // Lorem ipsum
      14, 0,0,0, // data len
      149, 0,0,0, 168, 0,0,0, 158, 0,0,0, 156, 0,0,0, 166, 0,0,0, // dolor
      85, 0,0,0, // space
      160, 0,0,0, 153, 0,0,0, 161, 0,0,0, // sit
      85, 0,0,0, // space
      150, 0,0,0, 154, 0,0,0, 155, 0,0,0, 170, 0,0,0, // amet
    ];
    let mut file = Cursor::new(Vec::<u8>::new());
    acd::dump(&mut file, PLAIN_DATA, TEST_CRYPT_KEY).unwrap();
    assert_eq!(EXPECTED_DUMPED_DATA, file.get_ref());
    file.set_position(0);
    let loaded = acd::load(&mut file, TEST_CRYPT_KEY).unwrap();
    assert_eq!(PLAIN_DATA.len(), loaded.len());
    for i in 0 .. loaded.len() {
      assert_eq!(loaded[i].0, PLAIN_DATA[i].0);
      assert_eq!(loaded[i].1, PLAIN_DATA[i].1);
    }
  }

  #[test]
  fn test_writing_and_reading() {
    let mut temp_file: PathBuf = env::temp_dir();
    temp_file.push("test-data.acd");
    let crypt_key: String = acd::crypt_key(&temp_file).unwrap();
    let entries = Vec::from([(
      "Quack quack", b"meow bark squeak oink moo neigh cluck"
    )]);
    acd::write(&temp_file, &entries, &crypt_key).unwrap();
    let loaded = acd::read(&temp_file, &crypt_key).unwrap();
    assert_eq!(entries.len(), loaded.len());
    for i in 0 .. entries.len() {
      assert_eq!(loaded[i].0, entries[i].0);
      assert_eq!(loaded[i].1, entries[i].1);
    }
  }
}
