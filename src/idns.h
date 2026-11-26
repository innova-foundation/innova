#ifndef IDNS_H
#define IDNS_H

#include "idnspacket.h"
#include "compat.h"

#include <boost/thread.hpp>

#include <atomic>
#include <string>

static const char IDNS_DEFAULT_BIND[] = "127.0.0.1";

class IDns {
  public:
    IDns(const char *bind_ip, uint16_t port_no,
         const char *gw_suffix, const char *allowed_suff, const char *local_fname, uint8_t verbose);
    ~IDns();

  private:
    IDns(const IDns&);
    IDns& operator=(const IDns&);

    void Run();
    IDnsLookupResult Lookup(const std::string& key, std::string& value);

    CIDnsZoneConfig m_config;
    CIDnsRateLimiter m_limiter;
    SOCKET m_sockfd;
    uint8_t m_verbose;
    std::atomic<bool> m_stop;
    boost::thread m_thread;
}; // class IDns

#endif // IDNS_H
