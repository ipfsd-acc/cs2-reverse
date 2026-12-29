// ============================================================================
// Counter-Strike 2 (Source 2) Particle Feature-Conditional Evaluator Simulator
//
// Verifies game/particles/feature_conditional.{h,cpp}, reconstructed from the
// conditional-expression string table of particles.dll (Build 27459479):
//
//   "mod != hlx"
//   "mod != csgo && mod != hlx"
//   "mod != dota && mod != hlx"
//   "mod != hlx || !m_bRefract"
//   "!m_bCastShadows || mod == csgo"
//   "m_bCastShadows || m_nLightType == PARTICLE_LIGHT_TYPE_FX || mod == csgo"
//   "m_nViewModelEffect == INHERITABLE_BOOL_TRUE"
//
// plus the branch-name table of engine2.dll (.data:0x1806B1630):
//   left4dead2, cs2, csgo, cstrike, dod, hl1mp, tf, hl2mp, dota, citadel
//
// Standalone C++20 reference verification suite. Zero external dependencies.
// ============================================================================

#include <iostream>
#include <iomanip>
#include <string>
#include <string_view>
#include <vector>

#include "../../game/particles/feature_conditional.h"
#include "../../game/particles/feature_conditional.cpp"

using namespace cs2::particles;

namespace {

int gPass = 0;
int gFail = 0;
int gSuites = 0;

void PrintSeparator(char ch = '=') {
    for (int i = 0; i < 80; ++i) std::cout << ch;
    std::cout << '\n';
}

void PrintTestHeader(int num, const char* title) {
    ++gSuites;
    std::cout << "\n[Test Case " << num << "] " << title << "\n";
    PrintSeparator('-');
}

bool Check(const char* label, bool condition) {
    std::cout << "  " << (condition ? "[PASS] " : "[FAIL] ") << label << '\n';
    if (condition) ++gPass; else ++gFail;
    return condition;
}

const char* TriName(Tri v) {
    switch (v) {
        case Tri::True:    return "TRUE";
        case Tri::False:   return "FALSE";
        default:           return "UNKNOWN";
    }
}

// Convenience: compile + evaluate in one step, printing the intermediate state.
Tri Eval(const char* expression, const IConditionContext& context) {
    std::string error;
    const FeatureCondition program = FeatureCondition::Compile(expression, &error);
    if (!program.IsValid()) {
        std::cout << "    expr: \"" << expression << "\"  -> PARSE ERROR (" << error << ")\n";
        return Tri::Unknown;
    }
    const Tri result = program.Evaluate(context);
    std::cout << "    expr: \"" << expression << "\"  (mod=" << context.ModName()
              << ")  -> " << TriName(result) << '\n';
    return result;
}

// ----------------------------------------------------------------------------
void RunTest1_ModComparisons() {
    PrintTestHeader(1, "Branch (`mod`) comparison - `mod != hlx`");
    DefinitionContext cs2("cs2");
    DefinitionContext hlx("hlx");

    Check("`mod != hlx` is TRUE on the cs2 branch", Eval("mod != hlx", cs2) == Tri::True);
    Check("`mod != hlx` is FALSE on the hlx branch", Eval("mod != hlx", hlx) == Tri::False);
    Check("`mod == csgo` is FALSE on cs2", Eval("mod == csgo", cs2) == Tri::False);
    Check("`mod == csgo` is TRUE on csgo", Eval("mod == csgo", DefinitionContext("csgo")) == Tri::True);
    Check("comparison is caseless (`MOD == CS2`)",
          Eval("MOD == CS2", cs2) == Tri::True);
}

void RunTest2_ConjunctionPrecedence() {
    PrintTestHeader(2, "`mod != csgo && mod != hlx` - the hlx-gated feature flags");
    const char* expr = "mod != csgo && mod != hlx";

    Check("csgo  -> FALSE (condition excludes csgo)", Eval(expr, DefinitionContext("csgo")) == Tri::False);
    Check("hlx   -> FALSE (condition excludes hlx)", Eval(expr, DefinitionContext("hlx")) == Tri::False);
    Check("cs2   -> TRUE (neither name matches)", Eval(expr, DefinitionContext("cs2")) == Tri::True);
    Check("dota  -> TRUE", Eval(expr, DefinitionContext("dota")) == Tri::True);
}

void RunTest3_ShadowCastDefaults() {
    PrintTestHeader(3, "`!m_bCastShadows || mod == csgo` - CS2 forces shadow casting");
    const char* expr = "!m_bCastShadows || mod == csgo";

    DefinitionContext cs2ShadowsOff("cs2");
    cs2ShadowsOff.SetCaseBool("m_bCastShadows", false);
    Check("shadows off on cs2 -> TRUE (negation wins)", Eval(expr, cs2ShadowsOff) == Tri::True);

    DefinitionContext dotaShadowsOn("dota");
    dotaShadowsOn.SetCaseBool("m_bCastShadows", true);
    Check("shadows on, mod=dota -> FALSE", Eval(expr, dotaShadowsOn) == Tri::False);

    DefinitionContext csgoShadowsOn("csgo");
    csgoShadowsOn.SetCaseBool("m_bCastShadows", true);
    Check("shadows on, mod=csgo -> TRUE", Eval(expr, csgoShadowsOn) == Tri::True);
}

void RunTest4_LightTypeChain() {
    PrintTestHeader(4, "`m_bCastShadows || m_nLightType == PARTICLE_LIGHT_TYPE_FX || mod == csgo`");
    const char* expr =
        "m_bCastShadows || m_nLightType == PARTICLE_LIGHT_TYPE_FX || mod == csgo";

    DefinitionContext fxLight("cs2");
    fxLight.SetCaseBool("m_bCastShadows", false);
    fxLight.SetField("m_nLightType", ConditionValue::MakeEnum("PARTICLE_LIGHT_TYPE_FX", 2));
    Check("FX light type on cs2 -> TRUE", Eval(expr, fxLight) == Tri::True);

    DefinitionContext pfLight("cs2");
    pfLight.SetCaseBool("m_bCastShadows", false);
    pfLight.SetField("m_nLightType", ConditionValue::MakeEnum("PARTICLE_LIGHT_TYPE_POINT", 1));
    Check("point light, no shadows, cs2 -> FALSE", Eval(expr, pfLight) == Tri::False);
    Check("point light, no shadows, csgo -> TRUE (third term)",
          Eval(expr, [&]() -> DefinitionContext& {
              pfLight = DefinitionContext("csgo");
              pfLight.SetCaseBool("m_bCastShadows", false);
              pfLight.SetField("m_nLightType", ConditionValue::MakeEnum("PARTICLE_LIGHT_TYPE_POINT", 1));
              return pfLight;
          }()) == Tri::True);
}

void RunTest5_InheritableTriState() {
    PrintTestHeader(5, "`m_nViewModelEffect == INHERITABLE_BOOL_TRUE` - tri-state bool");
    const char* expr = "m_nViewModelEffect == INHERITABLE_BOOL_TRUE";
    DefinitionContext context("cs2");

    context.SetCaseInheritable("m_nViewModelEffect", InheritableBool::Unset);
    Check("UNSET is not TRUE -> FALSE", Eval(expr, context) == Tri::False);

    context.SetCaseInheritable("m_nViewModelEffect", InheritableBool::False);
    Check("FALSE is not TRUE -> FALSE", Eval(expr, context) == Tri::False);

    context.SetCaseInheritable("m_nViewModelEffect", InheritableBool::True);
    Check("TRUE -> TRUE", Eval(expr, context) == Tri::True);
    Check("caseless spelling still resolves (`m_NVIEWMODELEFFECT == inheritable_bool_true`)",
          Eval("m_NVIEWMODELEFFECT == inheritable_bool_true", context) == Tri::True);
    Check("ordinal comparison matches the enum (`== 2`)", Eval("m_nViewModelEffect == 2", context) == Tri::True);
}

void RunTest6_ShortCircuit() {
    PrintTestHeader(6, "Short-circuit evaluation (`&&` / `||`)");
    DefinitionContext dota("dota");
    dota.SetCaseBool("m_bRefract", true);

    // Left side of && is false -> right side must not be looked up at all.
    std::string error;
    const FeatureCondition andProgram =
        FeatureCondition::Compile("mod == csgo && m_bRefract", &error);
    dota.ResetLookupCount();
    const Tri andResult = andProgram.Evaluate(dota);
    std::cout << "    `mod == csgo && m_bRefract` lookups=" << andProgram.LastLookupCount() << '\n';
    Check("`mod == csgo && m_bRefract` on dota -> FALSE", andResult == Tri::False);
    Check("right operand was NOT evaluated (1 lookup: mod only)",
          andProgram.LastLookupCount() == 1);

    const FeatureCondition orProgram =
        FeatureCondition::Compile("mod == hlx || !m_bRefract", &error);
    const Tri orResult = orProgram.Evaluate(dota);
    std::cout << "    `mod == hlx || !m_bRefract` lookups=" << orProgram.LastLookupCount() << '\n';
    Check("`mod == hlx || !m_bRefract` on dota (refract on) -> FALSE", orResult == Tri::False);
    Check("both operands were evaluated (2 lookups)", orProgram.LastLookupCount() == 2);
}

void RunTest7_UnknownFieldsFailClosed() {
    PrintTestHeader(7, "Unknown fields evaluate to Unknown and gate to FALSE");
    const char* cases[] = {
        "m_bNoSuchField",
        "m_bNoSuchField != 1",
        "!m_bNoSuchField",
        "m_bNoSuchField == false",
    };
    DefinitionContext cs2("cs2");
    for (const char* expr : cases) {
        const Tri result = Eval(expr, cs2);
        Check("unknown operand -> not TRUE", result != Tri::True);
    }
    std::string error;
    const FeatureCondition program = FeatureCondition::Compile("m_bNoSuchField", &error);
    Check("Gate() returns false for an unknown operand", !program.Gate(cs2));
}

void RunTest8_SymbolicConstants() {
    PrintTestHeader(8, "Symbolic enum constants without a known ordinal");
    DefinitionContext context("cs2");
    context.SetField("m_nLightType", ConditionValue::MakeEnum("PARTICLE_LIGHT_TYPE_FX", 2));

    Check("`m_nLightType == PARTICLE_LIGHT_TYPE_FX` -> TRUE (name match)",
          Eval("m_nLightType == PARTICLE_LIGHT_TYPE_FX", context) == Tri::True);
    Check("`m_nLightType != PARTICLE_LIGHT_TYPE_POINT` -> TRUE",
          Eval("m_nLightType != PARTICLE_LIGHT_TYPE_POINT", context) == Tri::True);
    Check("`m_nLightType == 0x2` -> TRUE (hex ordinal)", Eval("m_nLightType == 0x2", context) == Tri::True);
    Check("`m_nLightType == 0x3` -> FALSE", Eval("m_nLightType == 0x3", context) == Tri::False);
}

void RunTest9_StringLiterals() {
    PrintTestHeader(9, "Quoted string operands");
    DefinitionContext csgo("csgo");
    Check("`mod == 'csgo'` -> TRUE", Eval("mod == 'csgo'", csgo) == Tri::True);
    Check("`mod == \"csgo\"` -> TRUE", Eval("mod == \"csgo\"", csgo) == Tri::True);
    Check("`mod == 'hlx'` -> FALSE", Eval("mod == 'hlx'", csgo) == Tri::False);
    Check("`'CSGO' == mod` (reversed, caseless) -> TRUE", Eval("'CSGO' == mod", csgo) == Tri::True);
}

void RunTest10_MalformedInput() {
    PrintTestHeader(10, "Malformed conditions are rejected, never crash");
    const char* broken[] = {
        "",
        "mod !=",
        "(mod == csgo",
        "mod == csgo extra",
        "mod == csgo &&",
        "&& mod == csgo",
        "mod = csgo",
        "'unterminated",
    };
    DefinitionContext cs2("cs2");
    for (const char* expr : broken) {
        std::string error;
        const FeatureCondition program = FeatureCondition::Compile(expr, &error);
        const bool rejected = !program.IsValid();
        const std::string detail = error.empty() ? std::string() : (" (" + error + ")");
        std::cout << "    \"" << expr << "\" -> " << (rejected ? "rejected" : "ACCEPTED")
                  << detail << '\n';
        Check("malformed condition rejected and gates to false",
              rejected && !program.Gate(cs2));
    }
}

void RunTest11_WhitespaceAndNesting() {
    PrintTestHeader(11, "Whitespace, tabs, newlines and nested parentheses");
    DefinitionContext context("cs2");
    context.SetCaseBool("m_bRefract", false);
    const char* expr = "  ( (  mod\t!=   hlx )\n && ( !m_bRefract || ( mod == cs2 ) ) )  ";
    Check("nested condition with odd whitespace -> TRUE", Eval(expr, context) == Tri::True);

    const char* precedence = "mod == hlx || mod == cs2 && !m_bRefract";
    Check("`a || b && c` groups as `a || (b && c)`",
          Eval(precedence, context) == Tri::True);
}

void RunTest12_ModNameTable() {
    PrintTestHeader(12, "Every branch name from engine2.dll .data:0x1806B1630");
    int hlxMatches = 0;
    int csgoMatches = 0;
    for (int idx = 0; idx < kModNameCount; ++idx) {
        DefinitionContext context(kModNameTable[idx]);
        const FeatureCondition program = FeatureCondition::Compile("mod != hlx");
        if (!program.Gate(context)) ++hlxMatches;
        const FeatureCondition csgoProgram = FeatureCondition::Compile("mod == csgo");
        if (csgoProgram.Gate(context)) ++csgoMatches;
        std::cout << "    mod=" << std::left << std::setw(10) << kModNameTable[idx]
                  << " mod != hlx -> " << (program.Gate(context) ? "TRUE " : "FALSE")
                  << "   mod == csgo -> " << (csgoProgram.Gate(context) ? "TRUE" : "FALSE") << '\n';
    }
    Check("`mod != hlx` is TRUE for all 10 known branch names (hlx is not in the table)",
          hlxMatches == 0);
    Check("`mod == csgo` matches exactly one table entry", csgoMatches == 1);
}

void RunTest13_ConditionCache() {
    PrintTestHeader(13, "Per-definition condition cache (parse once, evaluate many)");
    ConditionCache cache;
    const char* expr = "mod != hlx";
    const FeatureCondition& first = cache.Get(expr);
    const FeatureCondition& second = cache.Get(expr);
    const FeatureCondition& third = cache.Get("mod != csgo && mod != hlx");

    Check("same expression yields the same cached program", &first == &second);
    Check("only one parse happened for the repeated expression", cache.ParseCount() == 2);
    Check("second lookup was a cache hit", cache.HitCount() == 1);
    Check("cached programs still evaluate", third.Gate(DefinitionContext("dota")));
    Check("cached program keeps its source text", first.Source() == expr);
}

}  // namespace

void RunTest14_LexerTokenFacts() {
    PrintTestHeader(14, "Token facts from the generated lexer (tokenNames[] @ 0x180597F40)");
    DefinitionContext cs2("cs2");
    cs2.SetCaseBool("m_bRefract", false);

    // LITERAL_TRUE / LITERAL_FALSE are real token types, not field lookups.
    Check("`true` gates unconditionally", Eval("true", cs2) == Tri::True);
    Check("`false` gates out", Eval("false", cs2) == Tri::False);
    Check("`TRUE` is the same token (caseless)", Eval("TRUE", cs2) == Tri::True);
    Check("`true && mod == cs2` -> TRUE", Eval("true && mod == cs2", cs2) == Tri::True);
    Check("`false || mod == cs2` -> TRUE", Eval("false || mod == cs2", cs2) == Tri::True);
    Check("`!false` -> TRUE", Eval("!false", cs2) == Tri::True);
    Check("`true` is not treated as an unknown field",
          Eval("true", cs2) == Tri::True && Eval("m_bNoSuchField", cs2) == Tri::Unknown);

    // SCOPE_QUALIFIER: identifiers may be qualified with `::`.
    cs2.SetCaseBool("feature::enabled", true);
    Check("`feature::enabled` resolves as one identifier",
          Eval("feature::enabled", cs2) == Tri::True);
    Check("`feature::enabled && mod == cs2` -> TRUE",
          Eval("feature::enabled && mod == cs2", cs2) == Tri::True);
    Check("unresolved scoped name fails closed",
          Eval("feature::absent", cs2) != Tri::True);

    // DOUBLE_QUOTED_STRING / SINGLE_QUOTED_STRING are distinct tokens.
    Check("double-quoted and single-quoted operands compare the same",
          Eval("mod == \"cs2\"", cs2) == Eval("mod == 'cs2'", cs2));

    // The compiler rejects variables whose name starts with '$'
    // ("Disallowed variable name: %s", sub_18044AA90).
    {
        std::string error;
        const FeatureCondition dollar = FeatureCondition::Compile("$time == 1", &error);
        Check("`$`-prefixed variable is rejected", !dollar.IsValid() && !dollar.Gate(cs2));
        const FeatureCondition plain = FeatureCondition::Compile("time == 1", &error);
        Check("the same name without `$` parses", plain.IsValid());
    }
}

// ---------------------------------------------------------------------------
// Test 15: constructs the grammar defines that this evaluator still rejects.
// The ladder in particles.dll also accepts `.member` (postfix, node kind 8) and the
// lexer emits brackets, braces and SEMICOLON that no rule ever consumes. Their
// evaluation semantics are not recovered, so they are rejected instead of
// approximated: invalid -> gate false.
// ---------------------------------------------------------------------------
void RunTest15_StillOutOfScope() {
    PrintTestHeader(15, "Constructs outside the implemented subset are rejected");
    const char* outside[] = {
        "m_bCastShadows.member",   // postfix member access, node kind 8
        "m_bCastShadows[0]",       // OPEN_BRACKET/CLOSE_BRACKET: lexed, never parsed
        "{mod:cs2;}",              // braces and SEMICOLON: lexed, never parsed
    };
    DefinitionContext cs2("cs2");
    cs2.SetCaseBool("m_bCastShadows", true);
    for (const char* expr : outside) {
        std::string error;
        const FeatureCondition program = FeatureCondition::Compile(expr, &error);
        const bool rejected = !program.IsValid();
        std::cout << "    \"" << expr << "\" -> " << (rejected ? "rejected" : "ACCEPTED")
                  << (error.empty() ? "" : (" (" + error + ")").c_str()) << '\n';
        Check("out-of-scope construct rejected, gates to false",
              rejected && !program.Gate(cs2));
    }
}

// ---------------------------------------------------------------------------
// Test 16: operator codes. Verified against particles.dll: the code is the
// operator's position in precedence order and lives in [node+8] right after the
// operator token is handed to the constructor. `-` carries NEGATIVE_TOK (13),
// which is why it takes 5 between `+` and `<`.
// ---------------------------------------------------------------------------
void RunTest16_OperatorCodes() {
    PrintTestHeader(16, "Operator codes match the particles.dll numbering");
    struct Row { const char* text; OperatorCode code; };
    const Row rows[] = {
        {"*", OperatorCode::Mul},          {"/", OperatorCode::Div},
        {"%", OperatorCode::Mod},          {"+", OperatorCode::Add},
        {"-", OperatorCode::Sub},          {"<", OperatorCode::Less},
        {">", OperatorCode::Greater},      {"<=", OperatorCode::LessEqual},
        {">=", OperatorCode::GreaterEqual}, {"==", OperatorCode::Equal},
        {"!=", OperatorCode::NotEqual},
    };
    for (const Row& row : rows) {
        const OperatorCode code = FeatureCondition::OperatorCodeFor(row.text);
        const bool ok = code == row.code &&
                        static_cast<int>(code) == static_cast<int>(row.code);
        std::cout << "    \"" << row.text << "\" -> code " << static_cast<int>(code) << '\n';
        Check((std::string("`") + row.text + "` maps to the recovered code").c_str(), ok);
    }
    Check("unknown operator text maps to None",
          FeatureCondition::OperatorCodeFor("%%") == OperatorCode::None);
    Check("name round-trips through the table",
          std::string(FeatureCondition::OperatorName(
              FeatureCondition::OperatorCodeFor(">="))) == ">=");
}

// ---------------------------------------------------------------------------
// Test 17: arithmetic levels (multiplicative codes 1..3, additive 4..5).
// ---------------------------------------------------------------------------
void RunTest17_Arithmetic() {
    PrintTestHeader(17, "Arithmetic: `*` `/` `%` bind tighter than `+` `-`");
    DefinitionContext cs2("cs2");
    cs2.SetCaseInt("m_nLightType", 3);
    cs2.SetCaseFloat("m_flRadius", 12.5);

    Check("`1 + 2 * 3 == 7` -> TRUE", Eval("1 + 2 * 3 == 7", cs2) == Tri::True);
    Check("`(1 + 2) * 3 == 9` -> TRUE", Eval("(1 + 2) * 3 == 9", cs2) == Tri::True);
    Check("`10 % 3 == 1` -> TRUE", Eval("10 % 3 == 1", cs2) == Tri::True);
    Check("`7 / 2 == 3` integer division -> TRUE", Eval("7 / 2 == 3", cs2) == Tri::True);
    Check("`7 / 2.0 == 3.5` float division -> TRUE", Eval("7 / 2.0 == 3.5", cs2) == Tri::True);
    Check("`2 - 3 - 4 == -5` left associative -> TRUE", Eval("2 - 3 - 4 == -5", cs2) == Tri::True);
    Check("`-3 + 5 == 2` prefix minus -> TRUE", Eval("-3 + 5 == 2", cs2) == Tri::True);
    Check("`m_nLightType + 1 == 4` field arithmetic -> TRUE",
          Eval("m_nLightType + 1 == 4", cs2) == Tri::True);
    Check("`m_flRadius * 2 == 25.0` -> TRUE", Eval("m_flRadius * 2 == 25.0", cs2) == Tri::True);
    Check("`1 + 2 > 2` additive binds before relational -> TRUE",
          Eval("1 + 2 > 2", cs2) == Tri::True);
}

// ---------------------------------------------------------------------------
// Test 18: relational level (codes 6..9).
// ---------------------------------------------------------------------------
void RunTest18_Relational() {
    PrintTestHeader(18, "Relational comparisons: `<` `>` `<=` `>=`");
    DefinitionContext cs2("cs2");
    cs2.SetCaseInt("m_nLightType", 3);
    cs2.SetCaseFloat("m_flRadius", 12.5);

    Check("`3 > 2` -> TRUE", Eval("3 > 2", cs2) == Tri::True);
    Check("`2 > 3` -> FALSE", Eval("2 > 3", cs2) == Tri::False);
    Check("`3 >= 3` -> TRUE", Eval("3 >= 3", cs2) == Tri::True);
    Check("`2 <= 1` -> FALSE", Eval("2 <= 1", cs2) == Tri::False);
    Check("`1 < 2` -> TRUE", Eval("1 < 2", cs2) == Tri::True);
    Check("`m_nLightType >= 3` -> TRUE", Eval("m_nLightType >= 3", cs2) == Tri::True);
    Check("`m_nLightType < 4 && mod == cs2` -> TRUE",
          Eval("m_nLightType < 4 && mod == cs2", cs2) == Tri::True);
    Check("`m_flRadius <= 12.5` -> TRUE", Eval("m_flRadius <= 12.5", cs2) == Tri::True);
    Check("`<=` is not read as `<` plus `=`", Eval("3 <= 3", cs2) == Tri::True);
}

// ---------------------------------------------------------------------------
// Test 19: arithmetic on anything that is not a number fails closed.
// ---------------------------------------------------------------------------
void RunTest19_ArithmeticFailClosed() {
    PrintTestHeader(19, "Arithmetic on non-numbers or by zero stays UNKNOWN");
    DefinitionContext cs2("cs2");
    cs2.SetCaseBool("m_bCastShadows", true);
    cs2.SetCaseInt("m_nLightType", 3);

    Check("`1 / 0` -> UNKNOWN", Eval("1 / 0", cs2) == Tri::Unknown);
    Check("`1 % 0` -> UNKNOWN", Eval("1 % 0", cs2) == Tri::Unknown);
    Check("`1.5 % 2` -> UNKNOWN (remainder stays integral)",
          Eval("1.5 % 2", cs2) == Tri::Unknown);
    Check("`m_bCastShadows + 1` -> UNKNOWN (bool is not a number)",
          Eval("m_bCastShadows + 1", cs2) == Tri::Unknown);
    Check("`mod + 1` -> UNKNOWN (string is not a number)",
          Eval("mod + 1", cs2) == Tri::Unknown);
    Check("`unknown_field > 1` -> UNKNOWN", Eval("unknown_field > 1", cs2) == Tri::Unknown);
    Check("`1 / 0 == 0` -> UNKNOWN, not FALSE", Eval("1 / 0 == 0", cs2) == Tri::Unknown);
    Check("an invalid expression never gates a definition",
          [&] {
              std::string error;
              const FeatureCondition program = FeatureCondition::Compile("1 / 0", &error);
              return program.IsValid() && !program.Gate(cs2) &&
                     program.Evaluate(cs2) == Tri::Unknown;
          }());
    Check("`0 / 5 == 0` still evaluates", Eval("0 / 5 == 0", cs2) == Tri::True);
}

// ---------------------------------------------------------------------------
// Test 20: ternary (root of the ladder, `'?'` = 0x34, `TOK_COLON` = 0x11).
// ---------------------------------------------------------------------------
void RunTest20_Ternary() {
    PrintTestHeader(20, "Conditional expression: `cond ? a : b`");
    DefinitionContext cs2("cs2");
    DefinitionContext dota("dota");

    Check("`(true ? 1 : 2) == 1` -> TRUE", Eval("(true ? 1 : 2) == 1", cs2) == Tri::True);
    Check("`(false ? 1 : 2) == 2` -> TRUE", Eval("(false ? 1 : 2) == 2", cs2) == Tri::True);
    Check("`(mod == cs2 ? 10 : 20) == 10` for cs2 -> TRUE",
          Eval("(mod == cs2 ? 10 : 20) == 10", cs2) == Tri::True);
    Check("same expression for dota -> FALSE",
          Eval("(mod == cs2 ? 10 : 20) == 10", dota) == Tri::False);
    Check("`mod == cs2 ? true : false` gates for cs2 -> TRUE",
          Eval("mod == cs2 ? true : false", cs2) == Tri::True);
    Check("unknown condition with disagreeing branches -> UNKNOWN",
          Eval("(unknown_field ? 1 : 2) == 1", cs2) == Tri::Unknown);
    Check("unknown condition with agreeing branches keeps the value -> TRUE",
          Eval("(unknown_field ? 5 : 5) == 5", cs2) == Tri::True);
    Check("missing `:` is a parse error",
          !FeatureCondition::Compile("true ? 1", nullptr).IsValid());
}

int main() {
    PrintSeparator('=');
    std::cout << " VALVE SOURCE 2: Particle Feature-Conditional Evaluator Simulator\n";
    std::cout << " Reconstructed from particles.dll (Build 27459479)\n";
    std::cout << " Branch-name table: engine2.dll .data:0x1806B1630\n";
    PrintSeparator('=');

    RunTest1_ModComparisons();
    RunTest2_ConjunctionPrecedence();
    RunTest3_ShadowCastDefaults();
    RunTest4_LightTypeChain();
    RunTest5_InheritableTriState();
    RunTest6_ShortCircuit();
    RunTest7_UnknownFieldsFailClosed();
    RunTest8_SymbolicConstants();
    RunTest9_StringLiterals();
    RunTest10_MalformedInput();
    RunTest11_WhitespaceAndNesting();
    RunTest12_ModNameTable();
    RunTest13_ConditionCache();
    RunTest14_LexerTokenFacts();
    RunTest15_StillOutOfScope();
    RunTest16_OperatorCodes();
    RunTest17_Arithmetic();
    RunTest18_Relational();
    RunTest19_ArithmeticFailClosed();
    RunTest20_Ternary();

    PrintSeparator('=');
    std::cout << "  Checks passed: " << gPass << " / " << (gPass + gFail) << '\n';
    if (gFail == 0) {
        std::cout << "  ALL " << gSuites << " / " << gSuites
                  << " FEATURE-CONDITIONAL TEST SUITES PASSED SUCCESSFULLY!\n";
    } else {
        std::cout << "  FAILURES: " << gFail << " check(s) failed.\n";
    }
    PrintSeparator('=');
    return gFail == 0 ? 0 : 1;
}
