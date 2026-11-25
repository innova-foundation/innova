#include <boost/test/unit_test.hpp>

#include "qt/guisafety.h"

BOOST_AUTO_TEST_SUITE(gui_safety_tests)

BOOST_AUTO_TEST_CASE(console_secret_commands_by_parsed_word)
{
    BOOST_CHECK(RpcCommandCarriesSecret("walletpassphrase pw 60"));
    BOOST_CHECK(RpcCommandCarriesSecret("z_importkey abc"));
    BOOST_CHECK(RpcCommandCarriesSecret("importstealthaddress a b"));
    BOOST_CHECK(RpcCommandCarriesSecret("z_importiv5viewingkey vk"));
    BOOST_CHECK(RpcCommandCarriesSecret("n_importdelegation x"));
    BOOST_CHECK(RpcCommandCarriesSecret("\"importprivkey\" k"));
    BOOST_CHECK(RpcCommandCarriesSecret("importprivkey\tk"));
    BOOST_CHECK(RpcCommandCarriesSecret("  IMPORTPRIVKEY k"));
    BOOST_CHECK(RpcCommandCarriesSecret("imp'ort'privkey k"));
    BOOST_CHECK(RpcCommandCarriesSecret("importprivkey \"unterminated"));
    BOOST_CHECK(!RpcCommandCarriesSecret("getinfo"));
    BOOST_CHECK(!RpcCommandCarriesSecret("getblock 0"));
    BOOST_CHECK(!RpcCommandCarriesSecret(""));
    BOOST_CHECK_EQUAL(RpcCommandWord("\"getinfo\" x"), "getinfo");
    BOOST_CHECK(RpcCommandRevealsSecret("\"dumpprivkey\" a"));
    BOOST_CHECK(RpcCommandRevealsSecret("z_exportiv5seed"));
    BOOST_CHECK(!RpcCommandRevealsSecret("getinfo"));
}

BOOST_AUTO_TEST_CASE(csv_cells_cannot_start_a_formula)
{
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("@SUM(A1)"), "'@SUM(A1)");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("-2+3+cmd"), "'-2+3+cmd");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("\tx"), "'\tx");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("-1.50000000"), "-1.50000000");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("+2"), "+2");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell("label"), "label");
    BOOST_CHECK_EQUAL(CsvNeutralizeCell(""), "");
}

BOOST_AUTO_TEST_SUITE_END()
