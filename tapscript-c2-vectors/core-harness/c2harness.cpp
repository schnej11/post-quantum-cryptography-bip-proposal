// SPDX-License-Identifier: CC0-1.0
//
// Runs spends in the bip-tapscript-c2 test-vectors.json format through VerifyScript of the
// Bitcoin Core tree this file is compiled in, and prints one line per entry:
//   <index>\t<OK|FAIL>\t<script error string>\t<comment>
// Usage: c2harness <vectors.json>
// The flags of each entry are used as listed. The signature cache is not involved
// (TransactionSignatureChecker, not CachingTransactionSignatureChecker).

#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <streams.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static script_verify_flags ParseFlags(const std::string& s)
{
    script_verify_flags flags{SCRIPT_VERIFY_NONE};
    if (s.empty() || s == "NONE") return flags;
    const auto& names{ScriptFlagNamesToEnum()};
    std::stringstream ss{s};
    std::string word;
    while (std::getline(ss, word, ',')) {
        const auto it{names.find(word)};
        if (it == names.end()) {
            std::cerr << "unknown flag " << word << "\n";
            std::exit(2);
        }
        flags |= it->second;
    }
    return flags;
}

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "usage: c2harness <vectors.json>\n";
        return 2;
    }
    std::ifstream in{argv[1]};
    std::stringstream buf;
    buf << in.rdbuf();
    UniValue tests;
    if (!tests.read(buf.str()) || !tests.isArray()) {
        std::cerr << "cannot parse " << argv[1] << "\n";
        return 2;
    }
    for (size_t n = 0; n < tests.size(); ++n) {
        const UniValue& test{tests[n]};
        CMutableTransaction mtx;
        SpanReader{ParseHex(test["tx"].get_str())} >> TX_NO_WITNESS(mtx);
        std::vector<CTxOut> prevouts;
        for (const UniValue& p : test["prevouts"].getValues()) {
            CTxOut txout;
            SpanReader{ParseHex(p.get_str())} >> txout;
            prevouts.push_back(txout);
        }
        const size_t idx{static_cast<size_t>(test["index"].getInt<int64_t>())};
        if (prevouts.size() != mtx.vin.size() || idx >= mtx.vin.size()) {
            std::cerr << "bad entry " << n << "\n";
            return 2;
        }
        const script_verify_flags flags{ParseFlags(test["flags"].get_str())};
        const UniValue& spend{test.exists("success") ? test["success"] : test["failure"]};
        const auto script_sig{ParseHex(spend["scriptSig"].get_str())};
        mtx.vin[idx].scriptSig = CScript(script_sig.begin(), script_sig.end());
        std::vector<std::vector<unsigned char>> stack;
        for (const UniValue& item : spend["witness"].getValues()) stack.push_back(ParseHex(item.get_str()));
        mtx.vin[idx].scriptWitness = CScriptWitness{stack};
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>(prevouts));
        TransactionSignatureChecker checker{&tx, static_cast<unsigned>(idx), prevouts[idx].nValue, txdata, MissingDataBehavior::FAIL};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        const bool ok{VerifyScript(tx.vin[idx].scriptSig, prevouts[idx].scriptPubKey, &tx.vin[idx].scriptWitness, flags, checker, &err)};
        std::cout << n << "\t" << (ok ? "OK" : "FAIL") << "\t" << ScriptErrorString(err) << "\t"
                  << (test.exists("comment") ? test["comment"].get_str() : "") << "\n";
    }
    return 0;
}
