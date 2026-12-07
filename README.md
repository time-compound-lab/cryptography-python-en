# Code for *Introduction to Cryptography*

Build and Break It in Python, from RSA and Elliptic Curves to Post-Quantum Cryptography

All the code from *Introduction to Cryptography* by Cole Ducade (Time & Compound Lab).

## Get the code

- Click the green **Code** button, then **Download ZIP**.
- Or with git: `git clone https://github.com/time-compound-lab/cryptography-python-en.git`

## Run it

Requirements: Python 3.9 or later (standard library only). extras/ only: cryptography (51.0), argon2-cffi (25.1)

Example:

```
python3 crypto.py
python3 run.py 5
```

## Layout

`crypto.py` is all the code from Chapters 1-16 in book order (the finished crypto.py you build up while reading). `chapters/` holds each chapter's code (`ch05.py` is Chapter 5, `appB.py` the solutions in Appendix B). `run.py` runs the code from any chapter: `python3 run.py 5` runs Chapters 1-4 silently, then Chapter 5 (`python3 run.py B` runs the solutions). `extras/` holds Chapter 16's how-to-write-it-in-practice examples, which need `pip install cryptography argon2-cffi` first.

## License

MIT. Copy it, change it, use it.
