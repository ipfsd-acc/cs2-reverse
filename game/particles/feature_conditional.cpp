// ============================================================================
// Implementation of the Source 2 particle feature-conditional engine.
// See feature_conditional.h for the evidence trail and the reconstructed rules.
// ============================================================================

#include "feature_conditional.h"

#include <cctype>
#include <cmath>
#include <cstdlib>

namespace cs2::particles {

// ----------------------------------------------------------------------------
// String helpers
// ----------------------------------------------------------------------------
std::string ToLower(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char ch : text) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

bool CaselessEquals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t idx = 0; idx < a.size(); ++idx) {
        const unsigned char ca = static_cast<unsigned char>(a[idx]);
        const unsigned char cb = static_cast<unsigned char>(b[idx]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

static bool IsIdentifierStart(char ch) {
    return std::isalpha(static_cast<unsigned char>(ch)) || ch == '_';
}
static bool IsIdentifierChar(char ch) {
    return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_';
}

// ----------------------------------------------------------------------------
// Operand equality
// ----------------------------------------------------------------------------
Tri ValueEquals(const ConditionValue& lhs, const ConditionValue& rhs) {
    if (!lhs.IsValid() || !rhs.IsValid()) return Tri::Unknown;

    const ValueKind lk = lhs.kind;
    const ValueKind rk = rhs.kind;

    // An unresolved identifier is compared as text against strings (branch names)
    // and as a name against enum values (symbolic constants). Against numbers it
    // carries no meaning at all.
    const bool ltext = (lk == ValueKind::Unresolved);
    const bool rtext = (rk == ValueKind::Unresolved);
    if (ltext || rtext) {
        if (ltext && rtext) return CaselessEquals(lhs.s, rhs.s) ? Tri::True : Tri::False;
        const ConditionValue& text = ltext ? lhs : rhs;
        const ConditionValue& other = ltext ? rhs : lhs;
        if (other.kind == ValueKind::String || other.kind == ValueKind::Enum) {
            return CaselessEquals(text.s, other.s) ? Tri::True : Tri::False;
        }
        return Tri::Unknown;
    }

    // Numeric family: Int / Float / Enum ordinal all compare numerically.
    const bool lnum = (lk == ValueKind::Int || lk == ValueKind::Float);
    const bool rnum = (rk == ValueKind::Int || rk == ValueKind::Float);
    if (lnum && rnum) {
        double a = (lk == ValueKind::Float) ? lhs.f : static_cast<double>(lhs.i);
        double b = (rk == ValueKind::Float) ? rhs.f : static_cast<double>(rhs.i);
        return (a == b) ? Tri::True : Tri::False;
    }

    if (lk == ValueKind::Bool && rk == ValueKind::Bool) {
        return (lhs.b == rhs.b) ? Tri::True : Tri::False;
    }
    // Bool against a number compares the numericized boolean (0 / 1).
    if (lk == ValueKind::Bool && (rk == ValueKind::Int || rk == ValueKind::Float || rk == ValueKind::Enum)) {
        ConditionValue number = (rk == ValueKind::Float) ? ConditionValue::MakeFloat(rhs.f)
                                                         : ConditionValue::MakeInt(rhs.i);
        return ValueEquals(ConditionValue::MakeInt(lhs.b ? 1 : 0), number);
    }
    if (rk == ValueKind::Bool && (lk == ValueKind::Int || lk == ValueKind::Float || lk == ValueKind::Enum)) {
        return ValueEquals(rhs, lhs);
    }

    // Enum <-> Enum: names first (both symbolic), else ordinals.
    if (lk == ValueKind::Enum && rk == ValueKind::Enum) {
        if (!lhs.s.empty() && !rhs.s.empty() && CaselessEquals(lhs.s, rhs.s)) return Tri::True;
        if (lhs.i >= 0 && rhs.i >= 0) return (lhs.i == rhs.i) ? Tri::True : Tri::False;
        // One side is a symbolic constant with no known ordinal and the names
        // differ - the values cannot be the same.
        return Tri::False;
    }
    // Enum <-> Int compares the ordinal.
    if (lk == ValueKind::Enum && rk == ValueKind::Int) {
        if (lhs.i < 0) return Tri::Unknown;
        return (lhs.i == rhs.i) ? Tri::True : Tri::False;
    }
    if (lk == ValueKind::Int && rk == ValueKind::Enum) return ValueEquals(rhs, lhs);

    // String operands (notably `mod`): caseless compare, and a string may also
    // match a symbolic enum constant by name.
    if (lk == ValueKind::String && rk == ValueKind::String) {
        return CaselessEquals(lhs.s, rhs.s) ? Tri::True : Tri::False;
    }
    if (lk == ValueKind::String && rk == ValueKind::Enum) {
        return CaselessEquals(lhs.s, rhs.s) ? Tri::True : Tri::False;
    }
    if (lk == ValueKind::Enum && rk == ValueKind::String) return ValueEquals(rhs, lhs);

    return Tri::Unknown;
}

// ----------------------------------------------------------------------------
// AST
// ----------------------------------------------------------------------------
using NodeKind = FeatureCondition::NodeKind;

FeatureCondition::FeatureCondition() = default;
FeatureCondition::~FeatureCondition() = default;
FeatureCondition::FeatureCondition(const FeatureCondition&) = default;
FeatureCondition& FeatureCondition::operator=(const FeatureCondition&) = default;
FeatureCondition::FeatureCondition(FeatureCondition&&) noexcept = default;
FeatureCondition& FeatureCondition::operator=(FeatureCondition&&) noexcept = default;

bool FeatureCondition::IsValid() const { return root_ >= 0; }

// ----------------------------------------------------------------------------
// Recursive-descent parser
//
//   expression := or_expr
//   or_expr    := and_expr ( '||' and_expr )*
//   and_expr   := equality ( '&&' equality )*
//   equality   := unary ( ('==' | '!=') unary )*
//   unary      := '!' unary | primary
//   primary    := '(' expression ')' | integer | string | identifier
// ----------------------------------------------------------------------------
namespace {

class Parser {
public:
    Parser(std::string_view text, std::vector<FeatureCondition::Node>* nodes, std::string* error)
        : text_(text), nodes_(nodes), error_(error) {}

    int Parse() {
        SkipSpace();
        if (AtEnd()) { Fail("empty condition"); return -1; }
        const int root = ParseOr();
        if (failed_) return -1;
        SkipSpace();
        if (!AtEnd()) { Fail("trailing characters after expression"); return -1; }
        return failed_ ? -1 : root;
    }

private:
    bool AtEnd() const { return pos_ >= text_.size(); }
    char Peek() const { return AtEnd() ? '\0' : text_[pos_]; }
    bool LookingAt(std::string_view token) const {
        return text_.compare(pos_, token.size(), token) == 0;
    }
    void SkipSpace() {
        while (!AtEnd() && (Peek() == ' ' || Peek() == '\t' || Peek() == '\n' || Peek() == '\r')) ++pos_;
    }
    void Fail(const char* reason) {
        failed_ = true;
        if (error_) {
            *error_ = reason;
            *error_ += " at offset ";
            *error_ += std::to_string(pos_);
        }
    }

    int AddNode(const FeatureCondition::Node& node) {
        nodes_->push_back(node);
        return static_cast<int>(nodes_->size()) - 1;
    }

    int ParseOr() {
        int left = ParseAnd();
        for (;;) {
            SkipSpace();
            if (!LookingAt("||")) return left;
            pos_ += 2;
            const int right = ParseAnd();
            if (failed_) return -1;
            FeatureCondition::Node node;
            node.kind = NodeKind::Or;
            node.lhs = left;
            node.rhs = right;
            left = AddNode(node);
        }
    }

    int ParseAnd() {
        int left = ParseEquality();
        for (;;) {
            SkipSpace();
            if (!LookingAt("&&")) return left;
            pos_ += 2;
            const int right = ParseEquality();
            if (failed_) return -1;
            FeatureCondition::Node node;
            node.kind = NodeKind::And;
            node.lhs = left;
            node.rhs = right;
            left = AddNode(node);
        }
    }

    int ParseEquality() {
        int left = ParseUnary();
        for (;;) {
            SkipSpace();
            bool negate = false;
            if (LookingAt("==")) {
                pos_ += 2;
            } else if (LookingAt("!=")) {
                pos_ += 2;
                negate = true;
            } else {
                return left;
            }
            const int right = ParseUnary();
            if (failed_) return -1;
            FeatureCondition::Node node;
            node.kind = negate ? NodeKind::NotEquals : NodeKind::Equals;
            node.lhs = left;
            node.rhs = right;
            left = AddNode(node);
        }
    }

    int ParseUnary() {
        SkipSpace();
        if (Peek() == '!') {
            ++pos_;
            const int child = ParseUnary();
            if (failed_) return -1;
            FeatureCondition::Node node;
            node.kind = NodeKind::Not;
            node.lhs = child;
            return AddNode(node);
        }
        return ParsePrimary();
    }

    int ParsePrimary() {
        SkipSpace();
        if (AtEnd()) { Fail("unexpected end of condition"); return -1; }

        if (Peek() == '(') {
            ++pos_;
            const int inner = ParseOr();
            if (failed_) return -1;
            SkipSpace();
            if (Peek() != ')') { Fail("missing ')'"); return -1; }
            ++pos_;
            return inner;
        }
        if (Peek() == '\'' || Peek() == '"') return ParseStringLiteral();
        if (std::isdigit(static_cast<unsigned char>(Peek()))) return ParseNumberLiteral();
        if (IsIdentifierStart(Peek())) return ParseIdentifier();
        Fail("unexpected character");
        return -1;
    }

    int ParseStringLiteral() {
        const char quote = Peek();
        ++pos_;
        std::string text;
        while (!AtEnd() && Peek() != quote) {
            text.push_back(Peek());
            ++pos_;
        }
        if (AtEnd()) { Fail("unterminated string literal"); return -1; }
        ++pos_;
        FeatureCondition::Node node;
        node.kind = NodeKind::Literal;
        node.value = ConditionValue::MakeString(text);
        return AddNode(node);
    }

    int ParseNumberLiteral() {
        const size_t start = pos_;
        while (!AtEnd() && IsIdentifierChar(Peek())) ++pos_;
        const std::string token(text_.substr(start, pos_ - start));
        char* end = nullptr;
        const long long value = std::strtoll(token.c_str(), &end, 0);
        if (end == nullptr || *end != '\0') { Fail("bad numeric literal"); return -1; }
        FeatureCondition::Node node;
        node.kind = NodeKind::Literal;
        node.value = ConditionValue::MakeInt(static_cast<int64_t>(value));
        return AddNode(node);
    }

    int ParseIdentifier() {
        const size_t start = pos_;
        while (!AtEnd() && IsIdentifierChar(Peek())) ++pos_;
        // SCOPE_QUALIFIER: a name may be qualified, e.g. `Class::VALUE`.
        while (pos_ + 2 < text_.size() && text_[pos_] == ':' && text_[pos_ + 1] == ':' &&
               IsIdentifierStart(text_[pos_ + 2])) {
            pos_ += 2;
            while (!AtEnd() && IsIdentifierChar(Peek())) ++pos_;
        }
        const std::string spelling(text_.substr(start, pos_ - start));

        FeatureCondition::Node node;
        if (CaselessEquals(spelling, "true") || CaselessEquals(spelling, "false")) {
            node.kind = NodeKind::Literal;
            node.value = ConditionValue::MakeBool(CaselessEquals(spelling, "true"));
            return AddNode(node);
        }
        node.kind = NodeKind::Field;
        node.name = ToLower(spelling);   // resolved at evaluation time
        node.spelling = spelling;
        return AddNode(node);
    }

    std::string_view text_;
    std::vector<FeatureCondition::Node>* nodes_ = nullptr;
    std::string* error_ = nullptr;
    size_t pos_ = 0;
    bool failed_ = false;
};

}  // namespace

FeatureCondition FeatureCondition::Compile(std::string_view source, std::string* error) {
    FeatureCondition program;
    program.source_.assign(source);
    std::string reason;
    Parser parser(source, &program.nodes_, &reason);
    program.root_ = parser.Parse();
    if (program.root_ < 0 && error) *error = reason;
    return program;
}

// ----------------------------------------------------------------------------
// Evaluation
// ----------------------------------------------------------------------------
Tri FeatureCondition::TruthyOf(int index, const IConditionContext& context) const {
    ConditionValue value;
    if (!EvaluateNode(index, context, &value)) return Tri::Unknown;
    return value.Truthiness();
}

bool FeatureCondition::EvaluateNode(int index, const IConditionContext& context,
                                    ConditionValue* out) const {
    if (index < 0 || index >= static_cast<int>(nodes_.size())) return false;
    const Node& node = nodes_[index];

    switch (node.kind) {
        case NodeKind::Literal:
            *out = node.value;
            return true;

        case NodeKind::Field: {
            if (node.name == "mod") {
                ++last_lookups_;
                *out = ConditionValue::MakeString(context.ModName());
                return true;
            }
            if (context.HasField(node.name)) {
                ++last_lookups_;
                *out = context.LookupField(node.name);
                return true;
            }
            // Not a field of this definition. It may still be a symbolic constant
            // (INHERITABLE_BOOL_TRUE / PARTICLE_LIGHT_TYPE_FX) or a bare branch name
            // ("hlx", "csgo"): keep the text, it only means something when compared.
            *out = ConditionValue::MakeUnresolved(node.spelling);
            return true;
        }

        case NodeKind::Not: {
            const Tri child = TruthyOf(node.lhs, context);
            out->kind = (child == Tri::Unknown) ? ValueKind::Invalid : ValueKind::Bool;
            out->b = (child == Tri::False);
            out->i = out->b ? 1 : 0;
            return true;
        }

        case NodeKind::And: {
            const Tri left = TruthyOf(node.lhs, context);
            if (left == Tri::False) { *out = ConditionValue::MakeBool(false); return true; }
            const Tri right = TruthyOf(node.rhs, context);
            const Tri result = TriAnd(left, right);
            if (result == Tri::Unknown) { *out = ConditionValue(); return true; }
            *out = ConditionValue::MakeBool(result == Tri::True);
            return true;
        }

        case NodeKind::Or: {
            const Tri left = TruthyOf(node.lhs, context);
            if (left == Tri::True) { *out = ConditionValue::MakeBool(true); return true; }
            const Tri right = TruthyOf(node.rhs, context);
            const Tri result = TriOr(left, right);
            if (result == Tri::Unknown) { *out = ConditionValue(); return true; }
            *out = ConditionValue::MakeBool(result == Tri::True);
            return true;
        }

        case NodeKind::Equals:
        case NodeKind::NotEquals: {
            ConditionValue lhs;
            ConditionValue rhs;
            if (!EvaluateNode(node.lhs, context, &lhs)) return false;
            if (!EvaluateNode(node.rhs, context, &rhs)) return false;
            Tri equal = ValueEquals(lhs, rhs);
            if (node.kind == NodeKind::NotEquals) equal = TriNot(equal);
            if (equal == Tri::Unknown) { *out = ConditionValue(); return true; }
            *out = ConditionValue::MakeBool(equal == Tri::True);
            return true;
        }

        case NodeKind::Invalid:
        default:
            return false;
    }
}

Tri FeatureCondition::Evaluate(const IConditionContext& context) const {
    last_lookups_ = 0;
    if (root_ < 0) return Tri::Unknown;
    return TruthyOf(root_, context);
}

// ----------------------------------------------------------------------------
// DefinitionContext
// ----------------------------------------------------------------------------
void DefinitionContext::SetField(std::string_view name, ConditionValue value) {
    fields_[ToLower(name)] = std::move(value);
}

bool DefinitionContext::HasField(std::string_view lower_name) const {
    return fields_.find(std::string(lower_name)) != fields_.end();
}

ConditionValue DefinitionContext::LookupField(std::string_view lower_name) const {
    ++lookups_;
    const auto it = fields_.find(std::string(lower_name));
    if (it == fields_.end()) return ConditionValue();  // ValueKind::Invalid
    return it->second;
}

// ----------------------------------------------------------------------------
// ConditionCache
// ----------------------------------------------------------------------------
const FeatureCondition& ConditionCache::Get(std::string_view source) {
    const std::string key(source);
    const auto it = programs_.find(key);
    if (it != programs_.end()) {
        ++hits_;
        return it->second;
    }
    ++parses_;
    return programs_.emplace(key, FeatureCondition::Compile(source)).first->second;
}

}  // namespace cs2::particles
