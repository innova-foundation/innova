// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Darkcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "net.h"
#include "collateralnodeconfig.h"
#include "util.h"

CCollateralnodeConfig collateralnodeConfig;

void CCollateralnodeConfig::clear() {
    LOCK(cs_entries);
    entries.clear();
}

void CCollateralnodeConfig::add(std::string alias, std::string ip, std::string privKey, std::string txHash, std::string outputIndex) {
    LOCK(cs_entries);
    CCollateralnodeEntry cme(alias, ip, privKey, txHash, outputIndex);
    entries.push_back(cme);
}

void CCollateralnodeConfig::purge(CCollateralnodeEntry cme) {
    LOCK(cs_entries);
    std::string line;
    std::string errMsg;
    boost::filesystem::path confPath(GetCollateralnodeConfigFile());
    boost::filesystem::path tempPath(GetCollateralnodeConfigFile().replace_extension(".temp"));
    boost::filesystem::ifstream fin(confPath);
    boost::filesystem::ofstream temp(tempPath);

    while (getline(fin, line)) {
        std::istringstream iss(line);
        std::string alias, ip, privKey, txHash, outputIndex;
        iss.str(line);
        iss.clear();
        iss >> alias >> ip >> privKey >> txHash >> outputIndex;
        if (alias != cme.getAlias())
        {
            temp << line << std::endl;
        }
    }

    temp.close();
    fin.close();

    boost::filesystem::remove(confPath);
    boost::filesystem::rename(tempPath,confPath);

    // clear the entries and re-read the config file
    entries.clear();
    read(errMsg);
}

bool CCollateralnodeConfig::read(std::string& strErr) {
    LOCK(cs_entries);
    boost::filesystem::ifstream streamConfig(GetCollateralnodeConfigFile());
    if (!streamConfig.good()) {
        return true; // No collateralnode.conf file is OK
    }

    for(std::string line; std::getline(streamConfig, line); )
    {
        if(line.empty()) {
            continue;
        }
        std::istringstream iss(line);
        std::string alias, ip, privKey, txHash, outputIndex;
        iss.str(line);
        iss.clear();
        if (!(iss >> alias >> ip >> privKey >> txHash >> outputIndex)) {
            //strErr = "Could not parse collateralnode.conf line: " + line;
            printf("Could not parse collateralnode.conf line: %s\n", line.c_str());
            streamConfig.close();
            return false;
        }

        if(CService(ip).GetPort() != 15539 && CService(ip).GetPort() != 14539)  {
            strErr = "Invalid port (must be 14539 for mainnet or 15539 for testnet) detected in collateralnode.conf: " + line;
            streamConfig.close();
            return false;
        }

        add(alias, ip, privKey, txHash, outputIndex);
    }

    streamConfig.close();
    return true;
}
