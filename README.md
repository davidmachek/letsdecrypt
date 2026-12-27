# Let's Decrypt

Let's Decrypt is a command-line decryption tool written in C. It supports 69 ciphers and encodings, from Caesar to AES-GCM and RSA, and can print the calculation behind each result.

The tool only decrypts. Its single library dependency beyond the C standard library is [GMP](https://gmplib.org), used for large-number arithmetic.

## Installation

Install a C compiler, `make` and GMP:

| Distribution    | Command                                        |
| --------------- | ---------------------------------------------- |
| Debian, Ubuntu  | `sudo apt install build-essential libgmp-dev`  |
| Arch Linux      | `sudo pacman -S base-devel gmp`                |
| Fedora          | `sudo dnf install gcc make gmp-devel`          |

Then build and install:

```sh
git clone https://github.com/davidmachek/letsdecrypt
cd letsdecrypt
make
make test
sudo make install
```

The default location is `/usr/local/bin`. Use `make install PREFIX=/path` to change it.

## Usage

```
letsdecrypt --CIPHER [options] --go-decrypt TEXT
```

The message can also come from a file with `--go-decrypt-file`, or from standard input.

### Examples

Decrypt a classical cipher:

```sh
letsdecrypt --vigenere --key LEMON --go-decrypt "LXFOPVEFRNHR"
```

Recover a Caesar shift without the key:

```sh
letsdecrypt --caesar --go-decrypt "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj"
```

Decrypt a file with AES-256-CBC:

```sh
letsdecrypt --aes-256 --mode cbc --key-file key.txt --iv-file iv.txt \
    --go-decrypt-file message.enc --save-decrypt message.txt
```

Decrypt with an RSA private key:

```sh
letsdecrypt --rsa --private-key key.pem --go-decrypt-file message.b64
```

Analyze a ciphertext for weaknesses:

```sh
letsdecrypt --vuln --go-decrypt "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj"
```

Identify an unknown message:

```sh
letsdecrypt --detect --go-decrypt "SGVsbG8gV29ybGQ="
```

### Showing the calculation

Add `--show-calculation` to print each step:

```
$ letsdecrypt --caesar --key 3 --go-decrypt "Khoor" --show-calculation
  caesar
  K: 10 - 3 = 7 mod 26 -> H
  h: 7 - 3 = 4 mod 26 -> e
  o: 14 - 3 = 11 mod 26 -> l
  o: 14 - 3 = 11 mod 26 -> l
  r: 17 - 3 = 14 mod 26 -> o
Hello
```

For block ciphers, every round of the first block is shown, followed by one line for each remaining block. Steps are written to standard error, so the decrypted message can still be piped or redirected.

## Vulnerability analysis

`--vuln` examines the ciphertext alone and estimates how likely it is to be breakable. Each finding is printed with a confidence percentage, followed by an overall score:

```
$ letsdecrypt --vuln --go-decrypt "$(cat message.txt)"
letters: 103, index of coincidence 0.0419 (English 0.0667, random 0.0385)
[100%] Polyalphabetic cipher with period 5 (Friedman test). Likely Vigenere key: LEMON, try --vigenere --key LEMON

Vulnerability: 100% (high)
```

| Input | Checks |
| ----- | ------ |
| Letters | Index of coincidence, chi-square and English scoring for Caesar shifts, monoalphabetic substitution, transposition, and the Friedman test for Vigenère-type ciphers with key recovery |
| Binary, hex or Base64 | Entropy, repeated ECB blocks, single-byte and repeating-key XOR with key recovery (Hamming distance), data that is only encoded |
| Numbers with `--key n=...,e=...` | Modulus size, factorization of close primes (Fermat), small private exponent (Wiener), unpadded messages with small `e`, repeated ciphertexts |

When a cipher is also given, for example `--vuln --des`, the known weaknesses of that algorithm are included. Use `--show-calculation` to see the intermediate statistics.

A score of 0% means no weakness was found in the ciphertext. It does not prove the encryption is secure: key reuse, weak passwords and implementation flaws cannot be seen from a single ciphertext. Short messages give less reliable results.

## Supported ciphers

| Category   | Algorithms |
| ---------- | ---------- |
| Public-key | RSA, ElGamal, EC ElGamal, Rabin, Paillier, Goldwasser-Micali, Merkle-Hellman |
| Block      | AES-128/192/256, DES, 3DES, Blowfish, Twofish, Serpent, IDEA, RC5, RC6, TEA, XTEA, Speck, SM4, Magma |
| Stream     | ChaCha20, ChaCha20-Poly1305, Salsa20, RC4, XOR, one-time pad |
| Token      | Fernet |
| Classical  | Caesar, ROT13, ROT47, Atbash, Affine, Substitution, Keyword, Vigenère, Beaufort, Variant Beaufort, Gronsfeld, Autokey, Porta, Trithemius, Playfair, Four-square, Hill, Polybius, Bifid, Nihilist, ADFGX, ADFGVX, Columnar, Double Columnar, Rail Fence, Scytale, Enigma I, Chaocipher, Bacon, Morse, Tap code, A1Z26 |
| Encoding   | Base64, Base58, Base32, Base16, Ascii85, Binary, URL |

Block ciphers support the ECB, CBC, CFB, OFB and CTR modes; CBC is the default. GCM is available for ciphers with a 16-byte block. RSA supports PKCS#1 v1.5, OAEP with SHA-1 or SHA-256, and raw decryption.

Run `letsdecrypt --list` to see the key format of every cipher.

## Options

| Option | Description |
| ------ | ----------- |
| `--go-decrypt TEXT` | Message to decrypt |
| `--go-decrypt-file FILE` | File to decrypt |
| `--format FORMAT` | Message format: `hex`, `base64` or `raw` |
| `--key KEY`, `--key-file FILE` | Decryption key |
| `--private-key FILE` | RSA private key in PEM format |
| `--iv IV`, `--iv-file FILE` | Initialization vector |
| `--nonce NONCE`, `--nonce-file FILE` | Nonce |
| `--mode MODE` | Block cipher mode, or RSA padding: `oaep`, `pkcs1`, `raw` |
| `--hash HASH` | OAEP hash: `sha1` or `sha256` |
| `--tag TAG` | Authentication tag; defaults to the last 16 bytes of the message |
| `--aad TEXT` | Additional authenticated data |
| `--no-padding` | Keep block cipher padding |
| `--show-calculation` | Print the calculation step by step |
| `--number` | Print public-key results as numbers |
| `--save-decrypt FILE` | Write the result to a file, replacing its contents |
| `--silence` | Hide informational notes |
| `--detect` | Suggest likely ciphers or encodings |
| `--vuln` | Analyze the ciphertext for weaknesses |

### Key and message formats

For block and stream ciphers, hexadecimal and Base64 input is detected automatically. To avoid ambiguity, set `--format` for the message and prefix the key, IV or nonce with `hex:`, `base64:` or `raw:`.

Blowfish, RC4, RC5, XOR and one-time pad keys have no fixed length and are read as plain text unless prefixed.

## Limitations

- Password-protected PEM files and the OpenSSH private key format are not supported.
- Key recovery is limited to Caesar, Affine, single-byte XOR and RSA with a modulus that is easy to factor. Results for very short messages may be wrong.
- Ciphers based on a 5x5 square treat I and J as the same letter.
- The implementation is not hardened against timing attacks. It is intended for learning, CTF challenges and recovering your own data.

## Testing

`make test` checks the ciphers against the vectors in `tests/vectors.txt` and the analyzer against `tests/vuln.txt`.

## License

Released under the [MIT License](LICENSE).

Project website: [rasmnout.tech/letsdecrypt](https://rasmnout.tech/letsdecrypt)
