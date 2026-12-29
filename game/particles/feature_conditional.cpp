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
        const int root = ParseTernary();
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

    // Ladder of the recovered grammar, one function per rule:
    //   ternary -> or -> and -> equality -> relational -> additive
    //           -> multiplicative -> unary -> primary
    // Each level binds exactly the operator codes particles.dll assigns to it.
    int ParseTernary() {
        const int condition = ParseOr();
        if (failed_) return -1;
        SkipSpace();
        if (!LookingAt("?")) return condition;
        pos_ += 1;
        const int when_true = ParseTernary();
        if (failed_) return -1;
        SkipSpace();
        if (!LookingAt(":")) { Fail("missing ':' in conditional expression"); return -1; }
        pos_ += 1;
        const int when_false = ParseTernary();
        if (failed_) return -1;
        FeatureCondition::Node node;
        node.kind = NodeKind::Ternary;
        node.lhs = condition;
        node.rhs = when_true;
        node.third = when_false;
        return AddNode(node);
    }

    int ParseEquality() {
        int left = ParseRelational();
        for (;;) {
            SkipSpace();
            OperatorCode op;
            if (LookingAt("==")) { pos_ += 2; op = OperatorCode::Equal; }
            else if (LookingAt("!=")) { pos_ += 2; op = OperatorCode::NotEqual; }
            else return left;
            left = MakeBinary(left, op, &Parser::ParseRelational);
            if (failed_) return -1;
        }
    }

    int ParseRelational() {
        int left = ParseAdditive();
        for (;;) {
            SkipSpace();
            OperatorCode op;
            // Two-character forms first, so `<=` never parses as `<`.
            if (LookingAt("<=")) { pos_ += 2; op = OperatorCode::LessEqual; }
            else if (LookingAt(">=")) { pos_ += 2; op = OperatorCode::GreaterEqual; }
            else if (LookingAt("<")) { pos_ += 1; op = OperatorCode::Less; }
            else if (LookingAt(">")) { pos_ += 1; op = OperatorCode::Greater; }
            else return left;
            left = MakeBinary(left, op, &Parser::ParseAdditive);
            if (failed_) return -1;
        }
    }

    int ParseAdditive() {
        int left = ParseMultiplicative();
        for (;;) {
            SkipSpace();
            OperatorCode op;
            if (LookingAt("+")) { pos_ += 1; op = OperatorCode::Add; }
            else if (LookingAt("-")) { pos_ += 1; op = OperatorCode::Sub; }
            else return left;
            left = MakeBinary(left, op, &Parser::ParseMultiplicative);
            if (failed_) return -1;
        }
    }

    int ParseMultiplicative() {
        int left = ParseUnary();
        for (;;) {
            SkipSpace();
            OperatorCode op;
            if (LookingAt("*")) { pos_ += 1; op = OperatorCode::Mul; }
            else if (LookingAt("/")) { pos_ += 1; op = OperatorCode::Div; }
            else if (LookingAt("%")) { pos_ += 1; op = OperatorCode::Mod; }
            else return left;
            left = MakeBinary(left, op, &Parser::ParseUnary);
            if (failed_) return -1;
        }
    }

    int MakeBinary(int left, OperatorCode op, int (Parser::*next)()) {
        const int right = (this->*next)();
        if (failed_) return -1;
        FeatureCondition::Node node;
        node.kind = NodeKind::Binary;
        node.op = op;
        node.lhs = left;
        node.rhs = right;
        return AddNode(node);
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
        // Prefix `-`: the lexer emits NEGATIVE_TOK for it, so `-x` and `a - x` share the
        // token and are told apart by position, exactly as in particles.dll.
        if (Peek() == '-') {
            ++pos_;
            const int child = ParseUnary();
            if (failed_) return -1;
            FeatureCondition::Node node;
            node.kind = NodeKind::Negate;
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
            const int inner = ParseTernary();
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
        bool is_float = false;
        while (!AtEnd() && IsIdentifierChar(Peek())) ++pos_;
        if (!AtEnd() && Peek() == '.' && pos_ + 1 < text_.size() &&
            std::isdigit(static_cast<unsigned char>(text_[pos_ + 1]))) {
            is_float = true;
            ++pos_;
            while (!AtEnd() && std::isdigit(static_cast<unsigned char>(Peek()))) ++pos_;
        }
        if (!AtEnd() && (Peek() == 'e' || Peek() == 'E')) {
            size_t look = pos_ + 1;
            if (look < text_.size() && (text_[look] == '+' || text_[look] == '-')) ++look;
            if (look < text_.size() && std::isdigit(static_cast<unsigned char>(text_[look]))) {
                is_float = true;
                pos_ = look;
                while (!AtEnd() && std::isdigit(static_cast<unsigned char>(Peek()))) ++pos_;
            }
        }
        const std::string token(text_.substr(start, pos_ - start));
        char* end = nullptr;
        FeatureCondition::Node node;
        node.kind = NodeKind::Literal;
        if (is_float) {
            const double value = std::strtod(token.c_str(), &end);
            if (end == nullptr || *end != '\0') { Fail("bad float literal"); return -1; }
            node.value = ConditionValue::MakeFloat(value);
            return AddNode(node);
        }
        const long long value = std::strtoll(token.c_str(), &end, 0);
        if (end == nullptr || *end != '\0') { Fail("bad numeric literal"); return -1; }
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
// Numeric coercion
// ----------------------------------------------------------------------------
namespace {

struct Numeric {
    bool is_float = false;
    int64_t i = 0;
    double f = 0.0;
};

// Only Int and Float are numbers. Bool, Enum, String, Unresolved and Invalid are not,
// so arithmetic on them yields Invalid and therefore Unknown -- never a silent zero.
bool NumericOf(const ConditionValue& value, Numeric* out) {
    switch (value.kind) {
        case ValueKind::Int:
            out->is_float = false;
            out->i = value.i;
            out->f = static_cast<double>(value.i);
            return true;
        case ValueKind::Float:
            out->is_float = true;
            out->f = value.f;
            out->i = static_cast<int64_t>(value.f);
            return true;
        default:
            return false;
    }
}

}  // namespace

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

        case NodeKind::Negate: {
            ConditionValue child;
            if (!EvaluateNode(node.lhs, context, &child)) return false;
            Numeric number;
            if (!NumericOf(child, &number)) { *out = ConditionValue(); return true; }
            *out = number.is_float ? ConditionValue::MakeFloat(-number.f)
                                   : ConditionValue::MakeInt(-number.i);
            return true;
        }

        case NodeKind::Binary: {
            ConditionValue lhs;
            ConditionValue rhs;
            if (!EvaluateNode(node.lhs, context, &lhs)) return false;
            if (!EvaluateNode(node.rhs, context, &rhs)) return false;
            *out = ConditionValue();

            if (node.op == OperatorCode::Equal || node.op == OperatorCode::NotEqual) {
                Tri equal = ValueEquals(lhs, rhs);
                if (node.op == OperatorCode::NotEqual) equal = TriNot(equal);
                if (equal == Tri::Unknown) return true;   // stays Invalid -> Unknown
                *out = ConditionValue::MakeBool(equal == Tri::True);
                return true;
            }

            Numeric a;
            Numeric b;
            if (!NumericOf(lhs, &a) || !NumericOf(rhs, &b)) return true;

            const bool as_float = a.is_float || b.is_float;
            switch (node.op) {
                case OperatorCode::Add:
                    *out = as_float ? ConditionValue::MakeFloat(a.f + b.f)
                                    : ConditionValue::MakeInt(a.i + b.i);
                    return true;
                case OperatorCode::Sub:
                    *out = as_float ? ConditionValue::MakeFloat(a.f - b.f)
                                    : ConditionValue::MakeInt(a.i - b.i);
                    return true;
                case OperatorCode::Mul:
                    *out = as_float ? ConditionValue::MakeFloat(a.f * b.f)
                                    : ConditionValue::MakeInt(a.i * b.i);
                    return true;
                case OperatorCode::Div:
                    if (as_float) {
                        if (b.f == 0.0) return true;      // fail closed, not inf
                        *out = ConditionValue::MakeFloat(a.f / b.f);
                        return true;
                    }
                    if (b.i == 0) return true;
                    *out = ConditionValue::MakeInt(a.i / b.i);
                    return true;
                case OperatorCode::Mod:
                    // `%` stays integral: a float operand is not a number for it.
                    if (a.is_float || b.is_float || b.i == 0) return true;
                    *out = ConditionValue::MakeInt(a.i % b.i);
                    return true;
                case OperatorCode::Less:
                case OperatorCode::Greater:
                case OperatorCode::LessEqual:
                case OperatorCode::GreaterEqual: {
                    bool result = false;
                    if (!a.is_float && !b.is_float) {
                        switch (node.op) {
                            case OperatorCode::Less: result = a.i < b.i; break;
                            case OperatorCode::Greater: result = a.i > b.i; break;
                            case OperatorCode::LessEqual: result = a.i <= b.i; break;
                            default: result = a.i >= b.i; break;
                        }
                    } else {
                        const double x = a.is_float ? a.f : static_cast<double>(a.i);
                        const double y = b.is_float ? b.f : static_cast<double>(b.i);
                        switch (node.op) {
                            case OperatorCode::Less: result = x < y; break;
                            case OperatorCode::Greater: result = x > y; break;
                            case OperatorCode::LessEqual: result = x <= y; break;
                            default: result = x >= y; break;
                        }
                    }
                    *out = ConditionValue::MakeBool(result);
                    return true;
                }
                default:
                    return true;
            }
        }

        case NodeKind::Ternary: {
            const Tri condition = TruthyOf(node.lhs, context);
            if (condition == Tri::True) return EvaluateNode(node.rhs, context, out);
            if (condition == Tri::False) return EvaluateNode(node.third, context, out);
            // Unknown condition: only a value both branches agree on can be trusted.
            ConditionValue when_true;
            ConditionValue when_false;
            if (!EvaluateNode(node.rhs, context, &when_true)) return false;
            if (!EvaluateNode(node.third, context, &when_false)) return false;
            *out = ConditionValue();
            if (when_true.IsValid() && when_false.IsValid() &&
                ValueEquals(when_true, when_false) == Tri::True) {
                *out = when_true;
            }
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
// Operator table (verified against particles.dll)
// ----------------------------------------------------------------------------
OperatorCode FeatureCondition::OperatorCodeFor(std::string_view text) {
    if (text == "*") return OperatorCode::Mul;
    if (text == "/") return OperatorCode::Div;
    if (text == "%") return OperatorCode::Mod;
    if (text == "+") return OperatorCode::Add;
    if (text == "-") return OperatorCode::Sub;
    if (text == "<") return OperatorCode::Less;
    if (text == ">") return OperatorCode::Greater;
    if (text == "<=") return OperatorCode::LessEqual;
    if (text == ">=") return OperatorCode::GreaterEqual;
    if (text == "==") return OperatorCode::Equal;
    if (text == "!=") return OperatorCode::NotEqual;
    return OperatorCode::None;
}

const char* FeatureCondition::OperatorName(OperatorCode code) {
    switch (code) {
        case OperatorCode::Mul: return "*";
        case OperatorCode::Div: return "/";
        case OperatorCode::Mod: return "%";
        case OperatorCode::Add: return "+";
        case OperatorCode::Sub: return "-";
        case OperatorCode::Less: return "<";
        case OperatorCode::Greater: return ">";
        case OperatorCode::LessEqual: return "<=";
        case OperatorCode::GreaterEqual: return ">=";
        case OperatorCode::Equal: return "==";
        case OperatorCode::NotEqual: return "!=";
        default: return "";
    }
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
