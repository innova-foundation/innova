#ifndef INNOVA_QT_GUISAFETY_H
#define INNOVA_QT_GUISAFETY_H

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <string>
#include <vector>

/**
 * Split shell command line into a list of arguments. Aims to emulate \c bash and friends.
 *
 * - Arguments are delimited with whitespace
 * - Extra whitespace at the beginning and end and between arguments will be ignored
 * - Text can be "double" or 'single' quoted
 * - The backslash \c \ is used as escape character
 *   - Outside quotes, any character can be escaped
 *   - Within double quotes, only escape \c " and backslashes before a \c " or another backslash
 *   - Within single quotes, no escaping is possible and no special interpretation takes place
 *
 * @param[out]   args        Parsed arguments will be appended to this list
 * @param[in]    strCommand  Command line to split
 */
inline bool parseCommandLine(std::vector<std::string> &args, const std::string &strCommand)
{
    enum CmdParseState
    {
        STATE_EATING_SPACES,
        STATE_ARGUMENT,
        STATE_SINGLEQUOTED,
        STATE_DOUBLEQUOTED,
        STATE_ESCAPE_OUTER,
        STATE_ESCAPE_DOUBLEQUOTED
    } state = STATE_EATING_SPACES;
    std::string curarg;
    for (char ch : strCommand)
    {
        switch(state)
        {
        case STATE_ARGUMENT: // In or after argument
        case STATE_EATING_SPACES: // Handle runs of whitespace
            switch(ch)
            {
            case '"': state = STATE_DOUBLEQUOTED; break;
            case '\'': state = STATE_SINGLEQUOTED; break;
            case '\\': state = STATE_ESCAPE_OUTER; break;
            case ' ': case '\n': case '\t':
                if(state == STATE_ARGUMENT) // Space ends argument
                {
                    args.push_back(curarg);
                    curarg.clear();
                }
                state = STATE_EATING_SPACES;
                break;
            default: curarg += ch; state = STATE_ARGUMENT;
            }
            break;
        case STATE_SINGLEQUOTED: // Single-quoted string
            switch(ch)
            {
            case '\'': state = STATE_ARGUMENT; break;
            default: curarg += ch;
            }
            break;
        case STATE_DOUBLEQUOTED: // Double-quoted string
            switch(ch)
            {
            case '"': state = STATE_ARGUMENT; break;
            case '\\': state = STATE_ESCAPE_DOUBLEQUOTED; break;
            default: curarg += ch;
            }
            break;
        case STATE_ESCAPE_OUTER: // '\' outside quotes
            curarg += ch; state = STATE_ARGUMENT;
            break;
        case STATE_ESCAPE_DOUBLEQUOTED: // '\' in double-quoted text
            if(ch != '"' && ch != '\\') curarg += '\\'; // keep '\' for everything but the quote and '\' itself
            curarg += ch; state = STATE_DOUBLEQUOTED;
            break;
        }
    }
    switch(state) // final state
    {
    case STATE_EATING_SPACES:
        return true;
    case STATE_ARGUMENT:
        args.push_back(curarg);
        return true;
    default: // ERROR to end in one of the other states
        return false;
    }
}

// Lower-cased command word; empty when the line does not parse.
inline std::string RpcCommandWord(const std::string& line)
{
    std::vector<std::string> args;
    if (!parseCommandLine(args, line) || args.empty())
        return std::string();
    std::string w = args[0];
    std::transform(w.begin(), w.end(), w.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return w;
}

// Commands whose arguments are secrets. A line that does not parse is treated as one.
inline bool RpcCommandCarriesSecret(const std::string& line)
{
    static const char* const kSensitive[] = {
        "walletpassphrase", "walletpassphrasechange", "encryptwallet",
        "importprivkey", "importwallet", "dumpwallet", "dumpprivkey",
        "z_importphrase", "z_exportphrase", "z_importiv5seed", "z_exportiv5seed",
        "z_importkey", "z_exportkey", "z_importviewingkey", "z_exportviewingkey",
        "z_importiv5viewingkey", "z_exportiv5viewingkey", "z_adoptphrase", "z_createiv5seed",
        "importstealthaddress", "n_importdelegation", "makekeypair",
        "signrawtransaction", "collateralnode",
    };
    std::string w = RpcCommandWord(line);
    if (w.empty())
        return line.find_first_not_of(" \t\n") != std::string::npos;
    for (size_t i = 0; i < sizeof(kSensitive) / sizeof(kSensitive[0]); ++i)
        if (w == kSensitive[i])
            return true;
    return w.find("import") != std::string::npos || w.find("passphrase") != std::string::npos ||
           w.find("privkey") != std::string::npos || w.find("phrase") != std::string::npos ||
           w.find("seed") != std::string::npos || w.find("viewingkey") != std::string::npos;
}

// Commands that reveal a key, seed or passphrase-unlocked wallet.
inline bool RpcCommandRevealsSecret(const std::string& line)
{
    std::string w = RpcCommandWord(line);
    return w == "dumpprivkey" || w == "dumpwallet" || w == "dumpphrase" ||
           w == "walletpassphrase" || w == "makekeypair" || w.find("export") != std::string::npos;
}

// A spreadsheet runs a cell that starts with = + - @ or a control character as a formula.
// Plain numbers stay as they are.
inline std::string CsvNeutralizeCell(const std::string& v)
{
    if (v.empty())
        return v;
    const char c = v[0];
    if (c != '=' && c != '+' && c != '-' && c != '@' && c != '\t' && c != '\r')
        return v;
    if (c == '-' || c == '+')
    {
        char* end = NULL;
        std::strtod(v.c_str(), &end);
        if (end && *end == '\0' && v.size() > 1)
            return v;
    }
    return "'" + v;
}

#endif // INNOVA_QT_GUISAFETY_H
