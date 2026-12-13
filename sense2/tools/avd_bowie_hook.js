// avd_bowie_hook.js - dump Fitbit Bowie keys.json from a rooted google_apis AVD.
//
// Local research helper (do NOT commit secrets). Requires a rooted AVD with
// frida-server and the Fitbit app signed into a Google account (device pairing
// is not needed). Compile with frida-compile (Frida 17 needs the Java bridge
// bundled):
//
//   npm i frida-java-bridge frida-compile
//   npx frida-compile avd_bowie_hook.js -o avd_bowie_hook.bundle.js
//
// Then run avd_bowie_hook_runner.py <encodedId> --pid <fitbit pid>.
import Java from 'frida-java-bridge';

var dumpedOnce = false;

// The okhttp ResponseBody class is R8-renamed, so reach the body through the
// okhttp Response object reflectively and read it with whichever 0-arg method
// returns a String (ResponseBody.string()).
function dumpCloseableBody(rawResp) {
  var Closeable = Java.use('java.io.Closeable').class;
  var InputStream = Java.use('java.io.InputStream').class;
  var Scanner = Java.use('java.util.Scanner');
  var candidates = [];

  var ms = rawResp.getClass().getMethods();
  for (var i = 0; i < ms.length; i++) {
    var m = ms[i];
    if (m.getParameterCount() === 0 && Closeable.isAssignableFrom(m.getReturnType())) {
      try {
        var v = m.invoke(rawResp, null);
        if (v !== null && !v.getClass().equals(rawResp.getClass())) candidates.push(['m:' + m.getName(), v]);
      } catch (e) {}
    }
  }
  var fs = rawResp.getClass().getDeclaredFields();
  for (var i = 0; i < fs.length; i++) {
    var f = fs[i];
    if (Closeable.isAssignableFrom(f.getType())) {
      try {
        f.setAccessible(true);
        var v = f.get(rawResp);
        if (v !== null && !v.getClass().equals(rawResp.getClass())) candidates.push(['f:' + f.getName(), v]);
      } catch (e) {}
    }
  }

  for (var c = 0; c < candidates.length; c++) {
    var label = candidates[c][0], body = candidates[c][1];
    var bms = body.getClass().getMethods();
    for (var j = 0; j < bms.length; j++) {
      var bm = bms[j];
      if (bm.getParameterCount() === 0 && bm.getReturnType().getName() === 'java.lang.String' && bm.getName() !== 'toString') {
        try {
          console.log('[RAW_BODY ' + label + '.' + bm.getName() + '()] ' + bm.invoke(body, null));
          return;
        } catch (e) { console.log('[str err] ' + e); }
      }
    }
    for (var j = 0; j < bms.length; j++) {
      var bm = bms[j];
      if (bm.getParameterCount() === 0 && InputStream.isAssignableFrom(bm.getReturnType())) {
        try {
          var stream = bm.invoke(body, null);
          if (stream !== null) {
            var sc = Scanner.$new(Java.cast(stream, Java.use('java.io.InputStream')), 'UTF-8').useDelimiter('\\A');
            console.log('[RAW_BODY ' + label + '.' + bm.getName() + '()] ' + (sc.hasNext() ? sc.next() : ''));
            return;
          }
        } catch (e) { console.log('[stream err] ' + e); }
      }
    }
  }
  console.log('[RAW_BODY] none found on ' + rawResp.getClass().getName());
}

Java.perform(function () {
  var OkHttpCall = Java.use('retrofit2.OkHttpCall');
  OkHttpCall.parseResponse.overloads.forEach(function (ov) {
    ov.implementation = function (rawResp) {
      try {
        var s = rawResp.toString();
        console.log('[rawResp] ' + s);
        if (!dumpedOnce && s.indexOf('keys.json') >= 0) {
          dumpedOnce = true;
          dumpCloseableBody(rawResp);
        }
      } catch (e) { console.log('[hook err] ' + e); }
      return ov.apply(this, arguments);
    };
  });
  console.log('[h] hooked OkHttpCall.parseResponse');
});

rpc.exports = {
  fetchkey: function (encodedId) {
    var out = [];
    Java.perform(function () {
      var BowieApi = Java.use('com.fitbit.bowie.network.BowieApi');
      var bases = ['https://android-api.fitbit.com/1/', 'https://api.fitbit.com/1/'];
      var insts = [];
      Java.choose('retrofit2.Retrofit', {
        onMatch: function (inst) {
          try { if (inst.baseUrl().toString().indexOf('fitbit.com') >= 0) insts.push(inst); } catch (e) {}
        },
        onComplete: function () {}
      });
      out.push('fitbit retrofit count=' + insts.length);
      for (var i = 0; i < insts.length; i++) {
        for (var j = 0; j < bases.length; j++) {
          try {
            var rb = insts[i].newBuilder().baseUrl(bases[j]).build();
            var api = Java.cast(rb.create(BowieApi.class), BowieApi);
            try {
              var res = api.fetchKey(encodedId).blockingGet();
              out.push('CALL ' + bases[j] + ' -> ' + (res ? res.toString() : 'null'));
            } catch (e) {
              out.push('CALL threw ' + bases[j] + ' -> ' + String(e).substring(0, 120));
            }
            return out;
          } catch (e) {}
        }
      }
    });
    return out;
  }
};
