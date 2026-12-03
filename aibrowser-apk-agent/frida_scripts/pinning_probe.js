// pinning_probe.js — BENIGN, read-only Frida probe (no bypass, no tampering).
// Reports whether the app exposes TLS trust / pinning machinery and whether the
// process is instrumentable at all (a resilience signal). It only LOGS; it does
// not disable pinning or modify behaviour.
'use strict';

function emit(tag, msg) { send({ probe: tag, detail: msg }); }

setTimeout(function () {
  try {
    if (!Java || !Java.available) { emit('java', 'Java runtime not available'); return; }
    Java.perform(function () {
      emit('attach', 'Frida attached to process (app is instrumentable)');
      var markers = [
        'javax.net.ssl.X509TrustManager',
        'okhttp3.CertificatePinner',
        'com.datatheorem.android.trustkit.TrustKit',
        'okhttp3.OkHttpClient'
      ];
      markers.forEach(function (cls) {
        try { Java.use(cls); emit('class-present', cls); }
        catch (e) { /* not present */ }
      });
      emit('done', 'probe complete (no modifications made)');
    });
  } catch (e) {
    emit('error', '' + e);
  }
}, 500);
