//! TODO: crate description.

use std::ffi::OsString;
use std::path::Path;

use os_str_bytes::OsStrBytesExt;


/// Writes the base-10 representation of a u8 to dst and returns how many
/// bytes were written to dst.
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


/// Generates an encryption key for a given file.
///
/// Returns [`None`] if the given path is invalid.
///
/// A valid path must have a file name that is at least 4 bytes long.
///
/// If the file name starts with `"data"` (case-insensitive), then the path
/// must have a parent whose file name also needs to be at least 4 bytes long.
#[allow(arithmetic_overflow)]
pub fn new_crypt_key<P: AsRef<Path>>(path: P) -> Option<String> {
  let path: &Path = path.as_ref();
  let mut name: OsString = path.file_name()?.to_owned();
  name.make_ascii_lowercase();
  if name.starts_with("data") {
    name = path.parent()?.file_name()?.to_owned();
    name.make_ascii_lowercase();
  }
  let name = name.as_encoded_bytes();
  let name_len = name.len();
  if name_len < 4 {
    return None;
  }
  let mut parts = [0u8; 8];
  // 1
  parts[0] = name.iter().sum();
  // 2
  parts[1] = {
    let mut n = 0;
    for i in (0 .. name_len-1).step_by(2) {
      n = n * name[i] - name[i + 1];
    }
    n
  };
  // 3
  parts[2] = {
    let mut n = 0;
    for i in (1 .. name_len-3).step_by(3) {
      n *= name[i];
      n = n / (name[i + 1] + 27);
      n -= 27 + name[i - 1];
    }
    n
  };
  // 4
  parts[3] = {
    let mut n = 131;
    for i in 1..name_len {
      n -= name[i];
    }
    n
  };
  // 5
  parts[4] = {
    let mut n = 66;
    for i in (1 .. name_len-4).step_by(4) {
      n = n * (name[i] + 15) * (name[i-1] + 15) + 22;
    }
    n
  };
  // 6
  parts[5] = {
    let mut n = 101;
    for i in (0 .. name_len-2).step_by(2) {
      n -= name[i];
    }
    n
  };
  // 7
  parts[6] = {
    let mut n = 171;
    for i in (0 .. name_len-2).step_by(2) {
      n = n % name[i];
    }
    n
  };
  // 8
  parts[7] = {
    let mut n = 171;
    for i in 0 .. name_len-1 {
      n = n / name[i] + name[i + 1];
    }
    n
  };
  // Assemling key
  const MAX_CRYPT_KEY_LEN: usize = 3 * 8 + 7;
  let mut crypt_key: Vec<u8> = Vec::with_capacity(MAX_CRYPT_KEY_LEN);
  let mut repr = [0u8; 3];
  for i in 0 .. parts.len()-1 {
    let len = u8toa(parts[i], &mut repr) as usize;
    crypt_key.extend(&repr[..len]);
    crypt_key.push(b'-');
  }
  let len = u8toa(parts[parts.len() - 1], &mut repr) as usize;
  crypt_key.extend(&repr[..len]);
  let crypt_key = unsafe {
    String::from_utf8_unchecked(crypt_key)
  };
  Some(crypt_key)
}


macro_rules! do_crypt {
  ($data:expr, $crypt_key:expr, $op:tt) => {{
    let data: &mut [u8] = $data.as_mut();
    let crypt_key: &[u8] = $crypt_key.as_ref();
    let crypt_key_len: usize = crypt_key.len();
    let mut n: usize = 0;
    for i in 0..data.len() {
      data[i] = data[i] $op crypt_key[n];
      n = (n + 1) % crypt_key_len;
    }
  }};
}


/// Encrypts given bytes using the given encryption key.
#[allow(arithmetic_overflow)]
fn encrypt<D: AsMut<[u8]>, K: AsRef<[u8]>>(mut data: D, crypt_key: K) {
  do_crypt!(data, crypt_key, +);
}


/// Decrypts given bytes using the given encryption key.
#[allow(arithmetic_overflow)]
fn decrypt<D: AsMut<[u8]>, K: AsRef<[u8]>>(mut data: D, crypt_key: K) {
  do_crypt!(data, crypt_key, -);
}


#[cfg(test)]
mod tests {
  use super::*;

  use std::path::PathBuf;
  use std::path::MAIN_SEPARATOR_STR as SEP;

  use constcat::concat as cat;

  macro_rules! joinpath {
    ($l:expr, $r:expr) => {
      cat!($l, SEP, $r)
    };
    ($l:expr, $r:expr, $($m:expr)*) => {
      joinpath!(joinpath!($l, $r), $($m)*)
    };
  }

  #[test]
  fn test_u8toa() {
    let buf = &mut [0u8; 3];
    let mut n_digits;

    n_digits = u8toa(5, buf);
    assert_eq!(buf, b"5\0\0");
    assert_eq!(n_digits, 1);

    n_digits = u8toa(32, buf);
    assert_eq!(buf, b"32\0");
    assert_eq!(n_digits, 2);

    n_digits = u8toa(255, buf);
    assert_eq!(buf, b"255");
    assert_eq!(n_digits, 3);
  }

  #[test]
  fn test_crypt_key_generation() {
    const FILE_TO_KEY: &[(&str, Option<&str>)] = &[
      (joinpath!("a", "testing"),         Some("254-7-113-249-206-21-55-104")),
      (joinpath!(".", "bc", "test"),      Some("192-45-0-55-66-241-55-117")),
      (joinpath!("..", "def", "t"),       None),
      (joinpath!("..", "def", "tes"),     None),
      (joinpath!("ghij", "🏎️"),            Some("226-151-245-145-58-247-28-144")),
      (joinpath!("klmno", "data"),        Some("33-150-122-205-66-141-64-112")),
      (joinpath!("pqrstu", "data.acd"),   Some("175-71-117-68-22-131-59-118")),
      (joinpath!("vwxyz", "DAtAbaNAnA$"), Some("88-191-111-161-66-119-53-123")),
    ];
    for (path, expected_key) in FILE_TO_KEY {
      print!("path: {:?}, expected: {:?}", path, expected_key);
      let new_keys = [
        new_crypt_key(path),
        new_crypt_key(Path::new(path)),
        new_crypt_key(PathBuf::from(path)),
      ];
      println!(", got: {:?}", new_keys[0]);
      for new_key in new_keys {
        assert_eq!(*expected_key, new_key.as_deref());
      }
    }
  }

  #[test]
  fn test_encryption_and_decryption() {
    const PLAIN_DATA: &[u8] = b"Lorem ipsum dolor sit amet";
    const ENCRYPTED_DATA: &[u8] = &[
      125, 168, 164, 146, 161, // Lorem
      85, // space
      150, 160, 160, 170, 162, // ipsum
      77, // space
      154, 165, 153, 161, 166, // dolor
      81, // space
      160, 158, 169, // sit
      77, // space
      146, 158, 156, 165 // amet
    ];
    let mut buf = Vec::from(PLAIN_DATA);
    let crypt_key = new_crypt_key("test").unwrap();
    encrypt(&mut buf, &crypt_key);
    assert_eq!(buf, ENCRYPTED_DATA);
    decrypt(&mut buf, &crypt_key);
    assert_eq!(buf, PLAIN_DATA);
  }
}
