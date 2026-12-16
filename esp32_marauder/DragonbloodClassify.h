#pragma once
#include <stdint.h>
#include <stddef.h>

// Dragonblood applicability classifier.
// Reads an RSN information element and reports which lock is in front of you.
// Deliberately standalone: no Arduino, no display, no globals, so it compiles
// on the host and can be unit tested.

namespace marauder {

enum class SecurityClass : uint8_t {
  Unknown = 0,
  Open,
  Wep,
  Wpa2Only,
  Wpa3Transition,  // PSK + SAE both offered
  Wpa3Only,        // SAE, no PSK fallback
  Owe,
  Enterprise,
};

enum class PmfStatus : uint8_t {
  Unknown = 0,
  Disabled,   // MFPC=0
  Capable,    // MFPC=1, MFPR=0
  Required,   // MFPC=1, MFPR=1
};

// How usable deauth is against this AP.
enum class DeauthViability : uint8_t {
  Unknown = 0,
  Direct,       // unprotected deauth accepted
  WindowOnly,   // only during association, before the PTK exists
  Blocked,      // PMF required and nothing else applies
};

struct RsnInfo {
  bool valid = false;
  bool has_psk = false;
  bool has_sae = false;
  bool has_owe = false;
  bool has_eap = false;
  PmfStatus pmf = PmfStatus::Unknown;
  SecurityClass security = SecurityClass::Unknown;
};

static constexpr uint8_t kRsnElementId = 48;
static constexpr uint8_t kOuiMsb = 0x00;
static constexpr uint8_t kOuiMid = 0x0F;
static constexpr uint8_t kOuiLsb = 0xAC;

// AKM suite types, low byte of the 00:0F:AC OUI
static constexpr uint8_t kAkm8021x = 0x01;
static constexpr uint8_t kAkmPsk = 0x02;
static constexpr uint8_t kAkmSae = 0x08;
static constexpr uint8_t kAkmOwe = 0x12;

// Finds element 48 in a tagged-element blob (beacon body after the 12 fixed
// bytes). Returns the element payload and its length, or false.
inline bool findRsnElement(const uint8_t* ies, size_t len,
                           const uint8_t** out, size_t* out_len) {
  if (ies == nullptr) return false;
  size_t i = 0;
  while (i + 2 <= len) {
    uint8_t id = ies[i];
    uint8_t elen = ies[i + 1];
    if (i + 2 + elen > len) return false;
    if (id == kRsnElementId) {
      *out = ies + i + 2;
      *out_len = elen;
      return true;
    }
    i += 2 + elen;
  }
  return false;
}

// Parses an RSN element payload. `ie` starts at the version field.
inline bool parseRsnElement(const uint8_t* ie, size_t len, RsnInfo& out) {
  if (ie == nullptr || len < 2) return false;

  uint16_t version = (uint16_t)(ie[0] | (ie[1] << 8));
  if (version != 1) return false;

  size_t i = 2;

  // group cipher suite
  if (i + 4 > len) return false;
  i += 4;

  // pairwise cipher suite list
  if (i + 2 > len) return false;
  uint16_t pairwise = (uint16_t)(ie[i] | (ie[i + 1] << 8));
  i += 2;
  if (i + (size_t)pairwise * 4 > len) return false;
  i += (size_t)pairwise * 4;

  // AKM suite list
  if (i + 2 > len) return false;
  uint16_t akm = (uint16_t)(ie[i] | (ie[i + 1] << 8));
  i += 2;
  if (i + (size_t)akm * 4 > len) return false;

  for (uint16_t k = 0; k < akm; k++) {
    const uint8_t* s = ie + i + (size_t)k * 4;
    if (s[0] != kOuiMsb || s[1] != kOuiMid || s[2] != kOuiLsb) continue;
    switch (s[3]) {
      case kAkmPsk:   out.has_psk = true; break;
      case kAkmSae:   out.has_sae = true; break;
      case kAkmOwe:   out.has_owe = true; break;
      case kAkm8021x: out.has_eap = true; break;
      default: break;
    }
  }
  i += (size_t)akm * 4;

  // RSN capabilities: bit 7 MFPR, bit 6 MFPC
  if (i + 2 > len) return false;
  uint16_t caps = (uint16_t)(ie[i] | (ie[i + 1] << 8));
  if (caps & 0x0080)      out.pmf = PmfStatus::Required;
  else if (caps & 0x0040) out.pmf = PmfStatus::Capable;
  else                    out.pmf = PmfStatus::Disabled;

  out.valid = true;
  return true;
}

inline SecurityClass classify(const RsnInfo& info) {
  if (!info.valid) return SecurityClass::Unknown;
  if (info.has_eap) return SecurityClass::Enterprise;
  if (info.has_owe) return SecurityClass::Owe;
  if (info.has_sae && info.has_psk) return SecurityClass::Wpa3Transition;
  if (info.has_sae) return SecurityClass::Wpa3Only;
  if (info.has_psk) return SecurityClass::Wpa2Only;
  return SecurityClass::Unknown;
}

inline DeauthViability deauthViability(const RsnInfo& info) {
  if (!info.valid) return DeauthViability::Unknown;

  const SecurityClass cls = classify(info);

  // Open and WEP have no PMF at all.
  if (cls == SecurityClass::Open || cls == SecurityClass::Wep) {
    return DeauthViability::Direct;
  }

  switch (info.pmf) {
    case PmfStatus::Disabled: return DeauthViability::Direct;
    case PmfStatus::Capable:  return DeauthViability::Direct;  // not enforced
    case PmfStatus::Required: return DeauthViability::WindowOnly;
    default:                  return DeauthViability::Unknown;
  }
}

// True only where the plain deauth-then-capture chain is expected to work.
inline bool dragonbloodApplicable(const RsnInfo& info) {
  if (!info.valid) return false;
  const SecurityClass cls = classify(info);
  if (cls != SecurityClass::Wpa3Transition) return false;
  return deauthViability(info) == DeauthViability::Direct;
}

inline const char* securityLabel(SecurityClass c) {
  switch (c) {
    case SecurityClass::Open:           return "OPEN";
    case SecurityClass::Wep:            return "WEP";
    case SecurityClass::Wpa2Only:       return "WPA2";
    case SecurityClass::Wpa3Transition: return "WPA3-T";
    case SecurityClass::Wpa3Only:       return "WPA3";
    case SecurityClass::Owe:            return "OWE";
    case SecurityClass::Enterprise:     return "ENT";
    default:                            return "?";
  }
}

inline const char* pmfLabel(PmfStatus p) {
  switch (p) {
    case PmfStatus::Disabled: return "PMF off";
    case PmfStatus::Capable:  return "PMF cap";
    case PmfStatus::Required: return "PMF req";
    default:                  return "PMF ?";
  }
}

inline const char* viabilityLabel(DeauthViability v) {
  switch (v) {
    case DeauthViability::Direct:     return "DEAUTH OK";
    case DeauthViability::WindowOnly: return "WINDOW ONLY";
    case DeauthViability::Blocked:    return "BLOCKED";
    default:                          return "?";
  }
}

}  // namespace marauder