# Packed data for the tests

Other programs have made these files, so the tests don't only check ICE against itself. There is nothing in them but made-up numbers.

| File | Made with | Why |
| --- | --- | --- |
| `long-codes.deflate` | zlib 1.3, with `Z_HUFFMAN_ONLY` | It has codes with every length, from 1 bit to 15 |
| `every-code.deflate` | zlib 1.3, with level 9 and `memLevel` 9 | It has copies with every length and every distance that there is a code for |
| `shrink.zip`, `reduce-*.zip` and `implode-*.zip` | [pack_old_methods.py](pack_old_methods.py) | PKZIP used these methods before 1993, and Explorer still unpacks them. The numbers are the factor, and the flags |
| `far.deflate64` | 7-Zip 23.01, with `-mm=Deflate64` | Windows packs large files like this |

The script for the old methods is a part of this project. But unzip, 7-Zip, Explorer in Windows and the library [zip](https://crates.io/crates/zip) for Rust have unpacked the results, as far as they know the method.

This Python script makes the contents of all files:

```python
def numbers(start):
    while True:
        start = (start * 1103515245 + 12345) & 0x7FFFFFFF
        yield start >> 8

now, after, long_codes = 1, 1, b""
for value in range(15):
    long_codes += bytes([value]) * now
    now, after = after, now + after + 1

def many_copies(count):
    source = numbers(3)
    text = bytearray(b"a")
    for i in range(count):
        distance = next(source) % min(len(text), 2 << i % 15) + 1
        for _ in range(next(source) % (2 << i % 8) + 3):
            text.append(text[-distance])
        text.append((next(source) & 0xFF) >> i % 8)
    return bytes(text)

every_code = many_copies(1000)
shrink = many_copies(1400)
reduce = implode = many_copies(300)

source = numbers(7)
random = bytes(next(source) & 0xFF for _ in range(1000))
far = random + bytes(50000) + random
```
