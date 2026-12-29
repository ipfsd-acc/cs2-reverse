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

void PrintSeparator(char ch = '=') {
    for (int i = 0; i < 80; ++i) std::cout << ch;
    std::cout << '\n';
}

void PrintTestHeader(int num, const char* title) {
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
// Test 15: constructs the recovered grammar accepts but this evaluator rejects.
// The parse ladder in particles.dll also defines `? :`, `<`, `>`, `<=`, `>=`,
// `+`, `-`, `*`, `/`, `%` and `.member`. Their evaluation semantics (value
// model, coercion of non-boolean results) are not recovered, so the evaluator
// rejects them instead of approximating: invalid -> gate false.
// ---------------------------------------------------------------------------
void RunTest15_GrammarGapRejected() {
    PrintTestHeader(15, "Grammar constructs outside the implemented subset are rejected");
    const char* outside[] = {
        "mod == cs2 ? true : false",   // ternary
        "m_nLightType >= 2",           // relational
        "m_flRadius + 1",              // additive
        "m_flRadius * 2",              // multiplicative
        "m_bCastShadows.member",       // postfix member access
        "m_bCastShadows[0]",           // OPEN_BRACKET/CLOSE_BRACKET: lexed, never parsed
        "{mod:cs2;}",                  // braces and SEMICOLON: lexed, never parsed
    };
    DefinitionContext cs2("cs2");
    for (const char* expr : outside) {
        std::string error;
        const FeatureCondition program = FeatureCondition::Compile(expr, &error);
        const bool rejected = !program.IsValid();
        std::cout << "    \"" << expr << "\" -> " << (rejected ? "rejected" : "ACCEPTED")
                  << (error.empty() ? "" : (" (" + error + ")").c_str()) << '\n';
        Check("unsupported grammar construct rejected, gates to false",
              rejected && !program.Gate(cs2));
    }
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
    RunTest15_GrammarGapRejected();

    PrintSeparator('=');
    std::cout << "  Checks passed: " << gPass << " / " << (gPass + gFail) << '\n';
    if (gFail == 0) {
        std::cout << "  ALL 15 / 15 FEATURE-CONDITIONAL TEST SUITES PASSED SUCCESSFULLY!\n";
    } else {
        std::cout << "  FAILURES: " << gFail << " check(s) failed.\n";
    }
    PrintSeparator('=');
    return gFail == 0 ? 0 : 1;
}
