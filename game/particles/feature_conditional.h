#ifndef CS2_PARTICLES_FEATURE_CONDITIONAL_H
#define CS2_PARTICLES_FEATURE_CONDITIONAL_H

// ============================================================================
// Counter-Strike 2 (Source 2) Particle Feature-Conditional Expression Engine
// Reconstructed from particles.dll (Build 27459479)
//
// What this is:
//   CParticleSystemDefinition stores, next to almost every authorable field, a
//   short textual condition that gates the field's behaviour (and its editor
//   tooltip) on the current branch and on other field values of the same
//   definition. The evaluator below is that gate: a tiny expression language
//   with &&, ||, !, ==, != and symbolic operands.
//
// Evidence (string table, particles.dll @ 0x1804E2D00..0x1804E30E0):
//   0x1804E2F00  "mod != hlx"
//   0x1804E2E38  "Simulation Options"        (tooltip block around the conditions)
//   0x1804E3028  "m_nViewModelEffect == INHERITABLE_BOOL_TRUE"
//   0x180522A3F  "!m_bCastShadows || mod == csgo"
//   0x180522A60  "m_bCastShadows || m_nLightType == PARTICLE_LIGHT_TYPE_FX || mod == csgo"
//   0x1804E2F28  "batch particle systems (DO NOT USE)"
//
// Why "mod" can only ever be compared, never satisfied, in a CS2 build:
//   engine2.dll keeps the branch-name table at .data:0x1806B1630 -
//     left4dead2, cs2, csgo, cstrike, dod, hl1mp, tf, hl2mp, dota, citadel
//   "hlx" is absent from it, so on CS2 `mod != hlx` is always true and the
//   hlx-specific branches of the particle system are dead but still compiled in.
//
// Semantics reconstructed here (each assumption is exercised by the simulator):
// - Operands: definition fields (caseless names, like KV3 keys), `mod`, boolean
//   literals, integer literals (dec/hex), quoted strings, and symbolic enum
//   constants (INHERITABLE_BOOL_TRUE, PARTICLE_LIGHT_TYPE_FX, ...).
// - `mod` is a string operand; comparisons are caseless.
// - Unknown operands are *not* an error: they evaluate to Invalid, Invalid
//   propagates as an unknown truth value (Kleene), and a condition that stays
//   unknown gates to false - i.e. the engine fails closed.
// - `&&` and `||` short-circuit, so a field lookup on the right side does not
//   happen when the left side already decided the result.
// - INHERITABLE_BOOL_* is a tri-state (unset / false / true); `unset` is not
//   equal to INHERITABLE_BOOL_TRUE.
//
// Standard: Pure ISO C++20, MSVC x64 compliant (/O2 /std:c++20 /EHsc /W4 /WX).
// Zero external runtime dependencies.
// ============================================================================

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cs2::particles {

// ----------------------------------------------------------------------------
// Authoritative engine constants (particles.dll @ Build 27459479)
// ----------------------------------------------------------------------------
constexpr uintptr_t VA_COND_MOD_NEQ_HLX              = 0x1804E2F00;
constexpr uintptr_t VA_COND_MOD_NEQ_CSGO_AND_HLX     = 0x1804E2F00;  // same blob, adjacent entry
constexpr uintptr_t VA_COND_VIEWMODEL_INHERIT_TRUE   = 0x1804E3028;
constexpr uintptr_t VA_COND_CAST_SHADOWS_MOD_CSGO    = 0x180522A3F;
constexpr uintptr_t VA_COND_LIGHT_TYPE_FX            = 0x180522A60;
constexpr uintptr_t VA_MOD_NAME_TABLE_ENGINE2        = 0x1806B1630;  // 10 qword mod-name pointers

// Mod-name table order, engine2.dll .data:0x1806B1630 (index -> name).
constexpr const char* kModNameTable[] = {
    "left4dead2", "cs2", "csgo", "cstrike", "dod",
    "hl1mp", "tf", "hl2mp", "dota", "citadel",
};
constexpr int kModNameCount = static_cast<int>(sizeof(kModNameTable) / sizeof(kModNameTable[0]));

// ----------------------------------------------------------------------------
// Tri-state truth value (Kleene logic: "undecided" is a distinct answer)
// ----------------------------------------------------------------------------
enum class Tri : uint8_t { False = 0, True = 1, Unknown = 2 };

constexpr Tri TriNot(Tri v) {
    return v == Tri::True ? Tri::False : (v == Tri::False ? Tri::True : Tri::Unknown);
}
constexpr Tri TriAnd(Tri a, Tri b) {
    if (a == Tri::False || b == Tri::False) return Tri::False;
    if (a == Tri::True && b == Tri::True) return Tri::True;
    return Tri::Unknown;
}
constexpr Tri TriOr(Tri a, Tri b) {
    if (a == Tri::True || b == Tri::True) return Tri::True;
    if (a == Tri::False && b == Tri::False) return Tri::False;
    return Tri::Unknown;
}

// ----------------------------------------------------------------------------
// ParticleInheritableBool_t (tri-state bool used by inheritable definition fields)
// ----------------------------------------------------------------------------
enum class InheritableBool : int32_t {
    Unset = 0,
    False = 1,
    True  = 2,
};

constexpr const char* InheritableBoolName(InheritableBool v) {
    switch (v) {
        case InheritableBool::True:  return "INHERITABLE_BOOL_TRUE";
        case InheritableBool::False: return "INHERITABLE_BOOL_FALSE";
        default:                     return "INHERITABLE_BOOL_UNSET";
    }
}

// ----------------------------------------------------------------------------
// Operand values
// ----------------------------------------------------------------------------
enum class ValueKind : uint8_t {
    Invalid = 0,   // evaluation produced nothing usable -> Unknown
    Unresolved,    // identifier that is not a field of this definition
    Bool, Int, Float, Enum, String
};

struct ConditionValue {
    ValueKind kind = ValueKind::Invalid;
    bool      b    = false;
    int64_t   i    = 0;
    double    f    = 0.0;
    std::string s;   // String payload, or Enum constant name

    static ConditionValue MakeBool(bool v) {
        ConditionValue out; out.kind = ValueKind::Bool; out.b = v; out.i = v ? 1 : 0; return out;
    }
    static ConditionValue MakeInt(int64_t v) {
        ConditionValue out; out.kind = ValueKind::Int; out.i = v; out.b = (v != 0); return out;
    }
    static ConditionValue MakeFloat(double v) {
        ConditionValue out; out.kind = ValueKind::Float; out.f = v; out.b = (v != 0.0); return out;
    }
    static ConditionValue MakeEnum(std::string_view name, int64_t ordinal = -1) {
        ConditionValue out; out.kind = ValueKind::Enum; out.s.assign(name); out.i = ordinal;
        out.b = (ordinal > 0);
        return out;
    }
    static ConditionValue MakeString(std::string_view v) {
        ConditionValue out; out.kind = ValueKind::String; out.s.assign(v); out.b = !out.s.empty();
        return out;
    }
    // Identifier that is neither a field nor a known value: it may still be a
    // symbolic constant (INHERITABLE_BOOL_TRUE) or a bare branch name (hlx),
    // so it is kept as text and only resolved when compared.
    static ConditionValue MakeUnresolved(std::string_view spelling) {
        ConditionValue out; out.kind = ValueKind::Unresolved; out.s.assign(spelling); return out;
    }
    static ConditionValue MakeInheritable(InheritableBool v) {
        return MakeEnum(InheritableBoolName(v), static_cast<int64_t>(v));
    }

    bool IsValid() const { return kind != ValueKind::Invalid; }

    // Truthiness used when an operand stands alone (e.g. "m_bRefract" or "!m_bRefract").
    Tri Truthiness() const {
        switch (kind) {
            case ValueKind::Invalid: return Tri::Unknown;
            case ValueKind::Unresolved: return Tri::Unknown;   // cannot stand alone
            case ValueKind::Bool:    return b ? Tri::True : Tri::False;
            case ValueKind::Int:     return i != 0 ? Tri::True : Tri::False;
            case ValueKind::Float:   return f != 0.0 ? Tri::True : Tri::False;
            case ValueKind::Enum:    return (i > 0) ? Tri::True : Tri::False;
            case ValueKind::String:  return s.empty() ? Tri::False : Tri::True;
        }
        return Tri::Unknown;
    }
};

// Caseless ASCII compare, matching Source 2's KV3 key/id comparison rules.
bool CaselessEquals(std::string_view a, std::string_view b);
std::string ToLower(std::string_view text);

// Equality of two operands. Returns Tri::Unknown if either side is Invalid.
Tri ValueEquals(const ConditionValue& lhs, const ConditionValue& rhs);

// ----------------------------------------------------------------------------
// Evaluation context: where field values and the branch name come from
// ----------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Operator codes
// ---------------------------------------------------------------------------
// The numbering is the one particles.dll stores in a binary node (`[this+8]`
// immediately after the operator token is passed to the node constructor), recovered
// with tools/ida/dump_operator_codes.py: the code is the operator's position in
// precedence order, `*` = 1 .. `!=` = 11.
//
//   code  token  operator      code  token  operator
//      1  0x2A   '*'             7  0x2F   '>'
//      2  0x2B   '/'             8  0x30   '<='
//      3  0x2C   '%'             9  0x31   '>='
//      4  0x2D   '+'            10  0x32   '=='
//      5  0x0D   '-'            11  0x33   '!='
//      6  0x2E   '<'
//
// `-` is the only one whose token is not in the 0x2A..0x33 run: the lexer emits
// NEGATIVE_TOK (13) for it, which is why the code lands between `+` and `<`.
enum class OperatorCode : uint8_t {
    None = 0,
    Mul = 1,
    Div = 2,
    Mod = 3,
    Add = 4,
    Sub = 5,
    Less = 6,
    Greater = 7,
    LessEqual = 8,
    GreaterEqual = 9,
    Equal = 10,
    NotEqual = 11,
};

class IConditionContext {
public:
    virtual ~IConditionContext() = default;

    // True when this definition actually has the field (caseless lookup).
    virtual bool HasField(std::string_view lower_name) const = 0;

    // `lower_name` is already lowercased. Only called when HasField() is true.
    virtual ConditionValue LookupField(std::string_view lower_name) const = 0;

    // Current branch name, e.g. "cs2" / "csgo". `mod` resolves through LookupField.
    virtual std::string_view ModName() const = 0;
};

// ----------------------------------------------------------------------------
// Compiled condition (immutable after Compile, safe to cache and share)
// ----------------------------------------------------------------------------
class FeatureCondition {
public:
    FeatureCondition();
    ~FeatureCondition();
    FeatureCondition(const FeatureCondition&);
    FeatureCondition& operator=(const FeatureCondition&);
    FeatureCondition(FeatureCondition&&) noexcept;
    FeatureCondition& operator=(FeatureCondition&&) noexcept;

    // Parses `source`. On a syntax error the program is left invalid and, when
    // `error` is non-null, a human readable reason is written there.
    static FeatureCondition Compile(std::string_view source, std::string* error = nullptr);

    // Operator table of particles.dll, exposed so the verification suite can assert
    // the numbering itself instead of trusting a comment: the code for an operator's
    // source text, and the source text for a code.
    static OperatorCode OperatorCodeFor(std::string_view text);
    static const char* OperatorName(OperatorCode code);

    bool IsValid() const;
    bool IsEmpty() const { return source_.empty(); }
    const std::string& Source() const { return source_; }

    // Kleene evaluation of the compiled expression.
    Tri Evaluate(const IConditionContext& context) const;

    // Engine-facing gate: only a definite True lets the feature through.
    bool Gate(const IConditionContext& context) const { return Evaluate(context) == Tri::True; }

    // Number of field lookups the last Evaluate() performed - used by the
    // verification suite to prove && / || short-circuiting.
    int LastLookupCount() const { return last_lookups_; }

    // Expression tree node (public so the recursive-descent parser can build it).
    enum class NodeKind : uint8_t {
        Invalid = 0, Literal, Field, Not, Negate, And, Or, Binary, Ternary
    };
    struct Node {
        NodeKind kind = NodeKind::Invalid;
        OperatorCode op = OperatorCode::None;   // NodeKind::Binary only
        int lhs = -1;
        int rhs = -1;
        int third = -1;                         // NodeKind::Ternary: the false branch
        ConditionValue value;   // Literal payload
        std::string name;       // operand name, lowercased (for context lookups)
        std::string spelling;   // operand name as written (for symbolic constants)
    };

private:
    bool EvaluateNode(int index, const IConditionContext& context, ConditionValue* out) const;
    Tri TruthyOf(int index, const IConditionContext& context) const;

    std::string source_;
    std::vector<Node> nodes_;
    int root_ = -1;
    mutable int last_lookups_ = 0;
};

// ----------------------------------------------------------------------------
// Convenience: a definition-shaped context (mod name + field table)
// ----------------------------------------------------------------------------
class DefinitionContext final : public IConditionContext {
public:
    explicit DefinitionContext(std::string_view mod_name) : mod_(mod_name) {}

    void SetField(std::string_view name, ConditionValue value);
    void SetCaseBool(std::string_view name, bool value) { SetField(name, ConditionValue::MakeBool(value)); }
    void SetCaseInt(std::string_view name, int64_t value) { SetField(name, ConditionValue::MakeInt(value)); }
    void SetCaseFloat(std::string_view name, double value) { SetField(name, ConditionValue::MakeFloat(value)); }
    void SetCaseInheritable(std::string_view name, InheritableBool value) {
        SetField(name, ConditionValue::MakeInheritable(value));
    }

    bool HasField(std::string_view lower_name) const override;
    ConditionValue LookupField(std::string_view lower_name) const override;
    std::string_view ModName() const override { return mod_; }

    // Instrumentation for the test suite.
    int LookupCount() const { return lookups_; }
    void ResetLookupCount() const { lookups_ = 0; }

private:
    std::string mod_;
    std::unordered_map<std::string, ConditionValue> fields_;
    mutable int lookups_ = 0;
};

// ----------------------------------------------------------------------------
// Per-definition condition cache (engine keeps these keyed by the raw string)
// ----------------------------------------------------------------------------
class ConditionCache {
public:
    const FeatureCondition& Get(std::string_view source);
    int ParseCount() const { return parses_; }
    int HitCount() const { return hits_; }

private:
    std::unordered_map<std::string, FeatureCondition> programs_;
    int parses_ = 0;
    int hits_   = 0;
};

}  // namespace cs2::particles

#endif  // CS2_PARTICLES_FEATURE_CONDITIONAL_H
