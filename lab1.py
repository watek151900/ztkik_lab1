from collections import Counter
import matplotlib.pyplot as plt
from math import gcd

ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
alpha_to_i = {c: i for i, c in enumerate(ALPH)}
i_to_alpha = {i: c for i, c in enumerate(ALPH)}
MOD = 26


def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a//b)*y1)


def modinv(a, m=MOD):
    a %= m
    g, x, _ = egcd(a, m)
    if g != 1:
        return None
    return x % m


def decrypt_affine(ciphertext, a, b):
    inv = modinv(a, MOD)
    if inv is None:
        raise ValueError("a not invertible mod 26")
    out = []
    for ch in ciphertext.upper():
        if ch in alpha_to_i:
            y = alpha_to_i[ch]
            p = (inv * (y - b)) % MOD
            out.append(i_to_alpha[p])
        else:
            out.append(ch)
    return "".join(out)


COMMON_WORDS = ["THE", "AND", "TO", "OF", "A", "IN", "IS", "IT", "YOU",
                "THAT", "HE", "WAS", "FOR", "ON", "ARE", "AS", "WITH", "HIS", "I"]


def word_score(text):
    up = text.upper()
    score = 0
    for w in COMMON_WORDS:
        if w in up:
            score += 1
    words = [w for w in up.split() if all(ch.isalpha() for ch in w)]
    score += 0.01 * len(words)
    return score


def solve_ab_from_pair(p1, p2, c1, c2):
    x1 = alpha_to_i[p1]
    x2 = alpha_to_i[p2]
    y1 = alpha_to_i[c1]
    y2 = alpha_to_i[c2]
    A = (x1 - x2) % MOD
    B = (y1 - y2) % MOD
    if A == 0:
        return []
    g = gcd(A, MOD)
    if B % g != 0:
        return []
    A_red = A // g
    B_red = B // g
    mod_red = MOD // g
    inv = modinv(A_red, mod_red)
    if inv is None:
        return []
    a0 = (inv * B_red) % mod_red
    sols = []
    for k in range(g):
        a = (a0 + k * mod_red) % MOD
        b = (y1 - a * x1) % MOD
        if gcd(a, MOD) == 1:
            sols.append((a, b))
    return sorted(set(sols))


def attack_by_equations(ciphertext, top_cipher=6, top_plain=["E", "T", "A", "O", "I", "N", "S", "R", "H", "L"], max_results=8):
    text_letters = [c for c in ciphertext.upper() if c.isalpha()]
    freq = Counter(text_letters)
    most_common_cipher = [c for c, _ in freq.most_common(top_cipher)]
    if len(most_common_cipher) < 2:
        most_common_cipher = list(ALPH)
    candidates = []
    seen_keys = set()
    for i in range(len(most_common_cipher)):
        for j in range(i+1, len(most_common_cipher)):
            c1 = most_common_cipher[i]
            c2 = most_common_cipher[j]
            for p1 in top_plain:
                for p2 in top_plain:
                    if p1 == p2:
                        continue
                    sols = solve_ab_from_pair(p1, p2, c1, c2)
                    for a, b in sols:
                        if (a, b) in seen_keys:
                            continue
                        seen_keys.add((a, b))
                        plain = decrypt_affine(ciphertext, a, b)
                        score = word_score(plain)
                        candidates.append(((a, b), score, plain))
    candidates.sort(key=lambda t: t[1], reverse=True)
    return candidates[:max_results]


def plot_histogram(ciphertext):
    """Generuje histogram częstości liter w szyfrogramie."""
    letters = [c for c in ciphertext.upper() if c.isalpha()]
    freq = Counter(letters)
    plt.bar(freq.keys(), freq.values())
    plt.title("Histogram częstości liter w szyfrogramie")
    plt.xlabel("Litera")
    plt.ylabel("Częstość wystąpień")
    plt.grid(True, axis='y', linestyle='--', alpha=0.7)
    plt.show()


ciphertext_example = "Laag iz zrcq, zrcy saqc za zrwu flisc orcv zrcy gvao zrcy ipc vaz fepc. Zcvva euc zrc gcyu, nez zrcy ipc qcpc zpcufiuucpu. Avly W, Jap, gvao zrc zpec faocp ah zrc Jawx. W oiu sez wv rilh, xcuzpaycx, nez zrpaemr wz'u Biveu Gcy, zrc Jawx sillcx za qc. Wz npaemrz qc rcpc ivx rcpc W oiu pcnapv. Oc sivvaz nliqc zrcuc spcizepcu, zrcy ipc ncwvm lcx ny i hiluc fpafrcz, iv wqfauzap ora gvaou vaz zrc ucspczu ah zrc Jawx. Ncralx zrc Zcvva, saqc za usijcvmc ivx xcucspizc zrwu uispcx pcilq. Qy npazrcpu, xwx W vaz zcll ah zrwu xiy? Xwx W vaz fpafrcuwdc zrwu qaqcvz? Vao, W owll uzaf zrcq. Vao W iq srivmcx, pcnapv zrpaemr zrc cvcpmy ah zrc Biveu Gcy. Hapcjcp naevx za zrc Jawx. Lcz wz nc gvaov, wh zrc Zcvva oivz zpec uiljizwav, zrcy owll liy xaov zrcwp ipqu, ivx oiwz hap zrc nifzwuq ah qy Biveu gcy. Wz wu zwqc. W owll zcisr zrcuc zpcufiuucpu zrc pcxcqfzwjc faocp ah qy Biveu gcy. Zrcy owll lcipv wz'u uwqflc zpezr. Zrc Zcvva ipc lauz, ivx zrcy owll pcuwuz. Nez W, Jap, owll slcivuc zrwu flisc ah zrcwp wqfepwzy."
plot_histogram(ciphertext_example)
results = attack_by_equations(ciphertext_example, top_cipher=6, top_plain=[
                              "E", "T", "A", "O", "I", "N", "S", "R", "H", "L"], max_results=10)

print("Szyfrogram:", ciphertext_example)
print("\nKandydaci:\n")
for idx, ((a, b), score, plain) in enumerate(results, start=1):
    print(f"#{idx}: (a={a}, b={b}), score={score:.4f}")
    print(plain)
    print("-"*60)
