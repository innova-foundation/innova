/*
 * Simple DNS server for Innova
 *
 * Lookup for names like "dns:example.i" in the local nameindex database.
 * Database is updates from blockchain, and keeps NMC-transactions.
 *
 * Supports standard RFC1034 UDP DNS protocol only
 *
 * Supported fields: A, AAAA, NS, PTR, MX, TXT, CNAME
 * Does not support: SOA, WKS, SRV
 * Does not support recursive query, authority zone and namezone transfers.
 *
 *
 * Author: maxihatop
 *
 * This code can be used according BSD license:
 * http://en.wikipedia.org/wiki/BSD_licenses
 *
 */

#include <stdio.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/types.h>
#include <stdlib.h>

#include <string.h>

#ifdef WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#include <ctype.h>

#include "namecoin.h"
#include "util.h"
#include "idns.h"
#include "idnsdescriptor.h"
#include "hooks.h"

/*---------------------------------------------------*/

#include "main.h"

#include <errno.h>
#include <fstream>

static const size_t IDNS_RECV_SIZE = 1024;
static const size_t IDNS_LOCAL_MAX = 1 << 15;

/*---------------------------------------------------*/

#ifdef WIN32
int inet_pton(int af, const char *src, void *dst)
{
  struct sockaddr_storage ss;
  int size = sizeof(ss);
  char src_copy[INET6_ADDRSTRLEN+1];

  ZeroMemory(&ss, sizeof(ss));
  /* stupid non-const API */
  strncpy (src_copy, src, INET6_ADDRSTRLEN+1);
  src_copy[INET6_ADDRSTRLEN] = 0;

  if (WSAStringToAddressA(src_copy, af, NULL, (struct sockaddr *)&ss, &size) == 0) {
    switch(af) {
      case AF_INET:
    *(struct in_addr *)dst = ((struct sockaddr_in *)&ss)->sin_addr;
    return 1;
      case AF_INET6:
    *(struct in6_addr *)dst = ((struct sockaddr_in6 *)&ss)->sin6_addr;
    return 1;
    }
  }
  return 0;
}

char *strsep(char **s, const char *ct)
{
    char *sstart = *s;
    char *end;

    if (sstart == NULL)
        return NULL;

    end = strpbrk(sstart, ct);
    if (end)
        *end++ = '\0';
    *s = end;
    return sstart;
}
#endif

/*---------------------------------------------------*/

IDns::IDns(const char *bind_ip, uint16_t port_no,
      const char *gw_suffix, const char *allowed_suff, const char *local_fname, uint8_t verbose)
    : m_limiter((uint32_t)GetRand(0xffffffff)), m_sockfd(INVALID_SOCKET), m_verbose(verbose), m_stop(false) {

    m_config.strGwSuffix = NormalizeIDnsGwSuffix(gw_suffix ? gw_suffix : "");
    m_config.setAllowedTld = ParseIDnsAllowedTlds(allowed_suff ? allowed_suff : "");
    if (local_fname != NULL && *local_fname) {
      std::ifstream f(local_fname, std::ios::binary);
      if (f) {
        std::string content(IDNS_LOCAL_MAX, '\0');
        f.read(&content[0], content.size());
        content.resize((size_t)f.gcount());
        m_config.mapLocal = ParseIDnsLocalConfig(content);
        // A descriptor names an onion service; plain DNS cannot answer it.
        for (std::map<std::string, std::string>::iterator it = m_config.mapLocal.begin(); it != m_config.mapLocal.end(); )
          if (IsIDnsRendezvousFamily(it->second))
            m_config.mapLocal.erase(it++);
          else
            ++it;
      }
    }

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port_no);
    const char *ip = (bind_ip && *bind_ip) ? bind_ip : IDNS_DEFAULT_BIND;
    if (inet_pton(AF_INET, ip, &address.sin_addr.s_addr) != 1)
      throw runtime_error(strprintf("IDns: invalid bind address %s", ip));

    m_sockfd = socket(PF_INET, SOCK_DGRAM, 0);
    if (m_sockfd == INVALID_SOCKET)
      throw runtime_error("IDns: cannot create socket");

    if (::bind(m_sockfd, (struct sockaddr *)&address, sizeof(address)) < 0) {
      closesocket(m_sockfd);
      throw runtime_error(strprintf("IDns: cannot bind to %s:%u", ip, port_no));
    }

#ifdef WIN32
    DWORD timeout = 250;
#else
    struct timeval timeout;
    timeout.tv_sec = 0;
    timeout.tv_usec = 250000;
#endif
    setsockopt(m_sockfd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));

    if (m_verbose > 0)
      printf("IDns: listening on %s:%u; allowed=%u local=%u\n", ip, port_no,
             (unsigned)m_config.setAllowedTld.size(), (unsigned)m_config.mapLocal.size());

    m_thread = boost::thread(&IDns::Run, this);
} // IDns::IDns

/*---------------------------------------------------*/

IDns::~IDns() {
    m_stop = true;
#ifndef WIN32
    shutdown(m_sockfd, SHUT_RDWR);
#endif
    m_thread.join();
    closesocket(m_sockfd);
    if (m_verbose > 0)
      printf("IDns: stopped\n");
} // IDns::~IDns

/*---------------------------------------------------*/

IDnsLookupResult IDns::Lookup(const std::string& key, std::string& value) {
  // Name state is read under cs_main; a busy lock answers SERVFAIL rather than block shutdown.
  for (int i = 0; i < 20 && !m_stop; ++i) {
    std::string raw;
    {
      TRY_LOCK(cs_main, lockMain);
      if (!lockMain) {
        MilliSleep(25);
        continue;
      }
      if (IsInitialBlockDownload())
        return IDNS_LOOKUP_BUSY;
      if (hooks == NULL || !hooks->getNameValue("dns:" + key, raw))
        return IDNS_LOOKUP_MISSING;
    }
    // Opening a sealed value is slow; cs_main is released first.
    return ResolveIDnsRecordValue("dns:" + key, raw, value) ? IDNS_LOOKUP_FOUND : IDNS_LOOKUP_MISSING;
  }
  return IDNS_LOOKUP_BUSY;
}

/*---------------------------------------------------*/

void IDns::Run() {
  RenameThread("innova-idns");
  uint8_t in[IDNS_RECV_SIZE];
  uint8_t out[IDNS_MAX_UDP];
  const IDnsLookupFn lookup = [this](const std::string& k, std::string& v) { return Lookup(k, v); };
  const IDnsRandFn rand = [](int n) { return (int)GetRand(n); };

  while (!m_stop) {
    struct sockaddr_in from;
    socklen_t fromlen = sizeof(from);
    int n = recvfrom(m_sockfd, (char *)in, sizeof(in), 0, (struct sockaddr *)&from, &fromlen);
    if (m_stop)
      break;
    if (n <= 0) {
      int err = WSAGetLastError();
      if (n < 0 && err != WSAEWOULDBLOCK && err != WSAEINTR && err != EAGAIN)
        MilliSleep(50);
      continue;
    }
    if (fromlen < (socklen_t)sizeof(from) || from.sin_family != AF_INET)
      continue;
    if (!m_limiter.Allow(from.sin_addr.s_addr, GetTime()))
      continue;
    size_t nOut = IDnsBuildResponse(in, (size_t)n, out, sizeof(out), m_config, lookup, rand);
    if (nOut == 0)
      continue;
    sendto(m_sockfd, (const char *)out, nOut, MSG_NOSIGNAL, (struct sockaddr *)&from, fromlen);
    m_limiter.Charge(from.sin_addr.s_addr, nOut);
    if (m_verbose > 1)
      printf("IDns: answered %d byte query with %u bytes\n", n, (unsigned)nOut);
  }
} // IDns::Run
