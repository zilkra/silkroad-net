// Reader for the vectors/*.txt files (format: vectors/README.md) and small check helpers.
// Standard library only.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace vec {

struct Case {
    std::string name;
    std::map<std::string, std::string> fields;

    bool has(const std::string &key) const { return fields.count(key) != 0; }

    const std::string &text(const std::string &key) const {
        const auto it = fields.find(key);
        if (it == fields.end()) {
            std::fprintf(stderr, "case %s: missing field '%s'\n", name.c_str(), key.c_str());
            std::exit(2);
        }
        return it->second;
    }

    std::vector<uint8_t> bytes(const std::string &key) const {
        const std::string &v = text(key);
        std::vector<uint8_t> out;
        if (v == "-") {
            return out;
        }
        if (v.size() % 2 != 0) {
            std::fprintf(stderr, "case %s: field '%s' has an odd number of hex digits\n", name.c_str(), key.c_str());
            std::exit(2);
        }
        for (size_t i = 0; i < v.size(); i += 2) {
            out.push_back(static_cast<uint8_t>((Nibble(v[i]) << 4) | Nibble(v[i + 1])));
        }
        return out;
    }

    uint32_t num(const std::string &key) const {
        return static_cast<uint32_t>(std::strtoul(text(key).c_str(), nullptr, 16));
    }

    bool flag(const std::string &key) const { return text(key) == "1"; }

private:
    int Nibble(char c) const {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        std::fprintf(stderr, "case %s: bad hex digit '%c' (lower case only)\n", name.c_str(), c);
        std::exit(2);
    }
};

inline std::string Trim(const std::string &s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return s.substr(b, e - b);
}

// Loads every case of one file from the vectors directory. Exits with status 2 on a bad file.
inline std::vector<Case> Load(const char *file) {
    const std::string path = std::string(SILKROAD_VECTORS_DIR) + "/" + file;
    std::ifstream in(path.c_str());
    if (!in) {
        std::fprintf(stderr, "cannot open %s\n", path.c_str());
        std::exit(2);
    }
    std::vector<Case> cases;
    Case cur;
    bool open = false;
    std::string raw;
    while (std::getline(in, raw)) {
        const std::string line = Trim(raw);
        if (line.empty() || line[0] == '#') continue;
        if (line.compare(0, 5, "case ") == 0) {
            cur = Case();
            cur.name = Trim(line.substr(5));
            open = true;
        } else if (line == "end") {
            cases.push_back(cur);
            open = false;
        } else if (open) {
            const size_t eq = line.find('=');
            if (eq == std::string::npos) {
                std::fprintf(stderr, "%s: bad line '%s'\n", file, line.c_str());
                std::exit(2);
            }
            cur.fields[Trim(line.substr(0, eq))] = Trim(line.substr(eq + 1));
        } else {
            std::fprintf(stderr, "%s: line outside a case: '%s'\n", file, line.c_str());
            std::exit(2);
        }
    }
    if (open) {
        std::fprintf(stderr, "%s: case '%s' has no end\n", file, cur.name.c_str());
        std::exit(2);
    }
    return cases;
}

inline std::string Hex(const std::vector<uint8_t> &b) {
    static const char *digits = "0123456789abcdef";
    if (b.empty()) return "-";
    std::string s;
    for (size_t i = 0; i < b.size(); ++i) {
        s += digits[b[i] >> 4];
        s += digits[b[i] & 15];
    }
    return s;
}

inline int g_failures = 0;
inline int g_checks = 0;

inline void Fail(const std::string &case_name, const char *what, const std::string &got, const std::string &want) {
    std::printf("FAIL %s: %s: got %s, want %s\n", case_name.c_str(), what, got.c_str(), want.c_str());
    ++g_failures;
}

inline void Bytes(const Case &c, const char *what, const std::vector<uint8_t> &got, const std::vector<uint8_t> &want) {
    ++g_checks;
    if (got != want) Fail(c.name, what, Hex(got), Hex(want));
}

inline void Num(const Case &c, const char *what, uint32_t got, uint32_t want) {
    ++g_checks;
    if (got != want) {
        char a[16], b[16];
        std::snprintf(a, sizeof(a), "%x", static_cast<unsigned>(got));
        std::snprintf(b, sizeof(b), "%x", static_cast<unsigned>(want));
        Fail(c.name, what, a, b);
    }
}

inline void Text(const Case &c, const char *what, const std::string &got, const std::string &want) {
    ++g_checks;
    if (got != want) Fail(c.name, what, got, want);
}

inline void True(const Case &c, const char *what, bool ok) {
    ++g_checks;
    if (!ok) Fail(c.name, what, "false", "true");
}

// Call at the end of main: the file must hold at least `min_cases` cases (a parse that finds
// nothing must not pass), and any failed check makes the program fail.
inline int Finish(const char *suite, size_t cases, size_t min_cases) {
    if (cases < min_cases) {
        std::printf("FAIL %s: %zu cases, expected at least %zu\n", suite, cases, min_cases);
        ++g_failures;
    }
    std::printf("%s: %zu cases, %d checks, %d failure(s)\n", suite, cases, g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}

} // namespace vec
