/* ==========================================================================
   Depth Stage — a translucent ribbon field for the console's lit surfaces.
   Hand-written WebGL, no dependency. If the context is unavailable or the
   shader fails, the canvas stays invisible and the CSS stage is the design.
   ========================================================================== */
(function () {
  "use strict";

  var canvases = Array.prototype.slice.call(
    document.querySelectorAll("canvas[data-stage]")
  );
  if (!canvases.length) return;

  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  var VERT = [
    "attribute vec2 a_pos;",
    "void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }",
  ].join("\n");

  var FRAG = [
    "precision highp float;",
    "uniform vec2 u_res;",
    "uniform float u_time;",
    "uniform float u_spec;",
    "uniform vec3 u_tint;",
    "uniform vec3 u_accent;",
    "uniform vec2 u_pointer;",
    "",
    "float hash(vec2 p) {",
    "  p = fract(p * vec2(123.34, 456.21));",
    "  p += dot(p, p + 45.32);",
    "  return fract(p.x * p.y);",
    "}",
    "",
    "vec4 ribbon(vec2 p, vec2 c, float R, float seed, float t) {",
    "  vec2 q = p - c + vec2(0.0001);",
    "  float r = length(q) + 0.0001;",
    "  float a = atan(q.y, q.x);",
    "  float wob = 1.0 + 0.072 * sin(a * 2.0 + t * 0.5 + seed)",
    "                  + 0.030 * sin(a * 3.0 - t * 0.37 + seed * 1.7);",
    "  float d = r - R * wob;",
    "  float w = R * 0.112 * (1.0 + 0.10 * sin(a * 4.0 - t * 0.22 + seed));",
    "  float x = clamp(d / w, -1.0, 1.0);",
    "  float z = sqrt(max(0.0, 1.0 - x * x));",
    "  vec2 dir = q / r;",
    "  vec3 n = normalize(vec3(dir * x, z + 0.18));",
    "  vec3 L = normalize(vec3(-0.5, 0.72, 0.55));",
    "  float diff = clamp(dot(n, L), 0.0, 1.0);",
    "  float rim = pow(1.0 - z, 2.4);",
    "  float spec = pow(max(dot(reflect(-L, n), vec3(0.0, 0.0, 1.0)), 0.0), 36.0);",
    "  float core = 1.0 - smoothstep(0.90, 1.0, abs(x));",
    "  float halo = exp(-pow(abs(d) / (w * 4.5), 2.0));",
    "  vec3 col = u_tint * (0.18 + 0.72 * diff) + u_accent * rim * 0.20;",
    "  col += vec3(0.92, 0.98, 1.0) * spec * u_spec;",
    "  return vec4(col * core + u_tint * halo * 0.28,",
    "              clamp(core * 0.90 + halo * 0.20, 0.0, 1.0));",
    "}",
    "",
    "void main() {",
    "  vec2 p = (gl_FragCoord.xy - 0.5 * u_res) / u_res.y;",
    "  p += u_pointer * 0.035;",
    "  float t = u_time;",
    "  p.x += sin(t * 0.07) * 0.012;",
    "  p.y += cos(t * 0.05) * 0.008;",
    "",
    "  float ang = t * 0.035;",
    "  float ca = cos(ang);",
    "  float sa = sin(ang);",
    "  vec2 pl = vec2(ca * p.x - sa * p.y, sa * p.x + ca * p.y);",
    "",
    "  vec4 big = ribbon(pl, vec2(0.56, 0.02), 0.60, 0.0, t);",
    "  vec4 small = ribbon(pl, vec2(-0.78, -0.34), 0.46, 2.1, t * 1.15);",
    "",
    "  vec3 col = big.rgb * big.a;",
    "  float alpha = big.a;",
    "  col = small.rgb * small.a + col * (1.0 - small.a);",
    "  alpha = small.a + alpha * (1.0 - small.a);",
    "",
    "  float glow = exp(-length(p - vec2(0.62, -0.18)) * 3.2);",
    "  col += u_accent * glow * 0.05;",
    "  alpha += glow * 0.05;",
    "",
    "  float edge = smoothstep(1.02, 0.30, abs(p.x));",
    "  col *= 0.88 + 0.22 * edge;",
    "  alpha *= 0.52 + 0.48 * edge;",
    "",
    "  float grain = hash(gl_FragCoord.xy + fract(t) * 120.0) - 0.5;",
    "  col += grain * 0.018;",
    "",
    "  alpha = clamp(alpha, 0.0, 0.94);",
    "  gl_FragColor = vec4(max(col, vec3(0.0)), alpha);",
    "}",
  ].join("\n");

  function readColor(token) {
    var value = getComputedStyle(document.documentElement)
      .getPropertyValue(token)
      .trim();
    var match = /^#([0-9a-f]{6})$/i.exec(value);
    if (!match) return null;
    var n = parseInt(match[1], 16);
    return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255];
  }

  function mix(a, b, k) {
    return [
      a[0] + (b[0] - a[0]) * k,
      a[1] + (b[1] - a[1]) * k,
      a[2] + (b[2] - a[2]) * k,
    ];
  }

  function palette() {
    var light = document.documentElement.getAttribute("data-theme") === "light";
    var bg = readColor("--bg") || (light ? [0.95, 0.96, 0.97] : [0.02, 0.03, 0.04]);
    var accent =
      readColor("--accent") || (light ? [0, 0.43, 0.52] : [0.38, 0.91, 1]);
    return {
      tint: mix(bg, accent, light ? 0.30 : 0.34),
      accent: accent,
      spec: light ? 0.14 : 0.55,
    };
  }

  function compile(gl, type, source) {
    var shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      gl.deleteShader(shader);
      return null;
    }
    return shader;
  }

  function build(canvas) {
    var gl = null;
    try {
      gl =
        canvas.getContext("webgl", {
          alpha: true,
          antialias: false,
          depth: false,
          premultipliedAlpha: true,
          powerPreference: "low-power",
        }) || canvas.getContext("experimental-webgl");
    } catch (error) {
      gl = null;
    }
    if (!gl) return null;

    var vs = compile(gl, gl.VERTEX_SHADER, VERT);
    var fs = compile(gl, gl.FRAGMENT_SHADER, FRAG);
    if (!vs || !fs) return null;

    var program = gl.createProgram();
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null;
    gl.useProgram(program);

    var buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
      gl.STATIC_DRAW
    );
    var loc = gl.getAttribLocation(program, "a_pos");
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

    gl.disable(gl.DEPTH_TEST);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.clearColor(0, 0, 0, 0);

    return {
      gl: gl,
      program: program,
      uniforms: {
        res: gl.getUniformLocation(program, "u_res"),
        time: gl.getUniformLocation(program, "u_time"),
        spec: gl.getUniformLocation(program, "u_spec"),
        tint: gl.getUniformLocation(program, "u_tint"),
        accent: gl.getUniformLocation(program, "u_accent"),
        pointer: gl.getUniformLocation(program, "u_pointer"),
      },
    };
  }

  var stage = {
    canvas: null,
    gl: null,
    uniforms: null,
    width: 0,
    height: 0,
    dpr: 1,
    start: 0,
    elapsed: 0,
    visible: true,
    pointer: { x: 0, y: 0 },
    pointerTarget: { x: 0, y: 0 },
    frame: 0,
    running: false,
    colors: palette(),
  };

  function resize() {
    var canvas = stage.canvas;
    if (!canvas) return;
    var rect = canvas.getBoundingClientRect();
    var width = Math.max(1, Math.round(rect.width));
    var height = Math.max(1, Math.round(rect.height));
    var dpr = Math.min(window.devicePixelRatio || 1, 1.6);
    if (width * height * dpr * dpr > 2600000) {
      dpr = Math.max(1, Math.sqrt(2600000 / (width * height)));
    }
    if (width === stage.width && height === stage.height && dpr === stage.dpr) {
      return;
    }
    stage.width = width;
    stage.height = height;
    stage.dpr = dpr;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    if (!stage.running) draw(0);
  }

  function draw(seconds) {
    var gl = stage.gl;
    if (!gl) return;
    var u = stage.uniforms;
    gl.viewport(0, 0, stage.canvas.width, stage.canvas.height);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.uniform2f(u.res, stage.canvas.width, stage.canvas.height);
    gl.uniform1f(u.time, seconds);
    gl.uniform1f(u.spec, stage.colors.spec);
    gl.uniform3f(
      u.tint,
      stage.colors.tint[0],
      stage.colors.tint[1],
      stage.colors.tint[2]
    );
    gl.uniform3f(
      u.accent,
      stage.colors.accent[0],
      stage.colors.accent[1],
      stage.colors.accent[2]
    );
    gl.uniform2f(u.pointer, stage.pointer.x, stage.pointer.y);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
  }

  function loop(now) {
    if (!stage.running) return;
    if (!stage.start) stage.start = now;
    if (stage.visible && !document.hidden) {
      stage.elapsed = (now - stage.start) / 1000;
      stage.pointer.x += (stage.pointerTarget.x - stage.pointer.x) * 0.05;
      stage.pointer.y += (stage.pointerTarget.y - stage.pointer.y) * 0.05;
      draw(stage.elapsed);
    }
    stage.frame = window.requestAnimationFrame(loop);
  }

  function startLoop() {
    if (reduceMotion.matches) {
      stopLoop();
      draw(0);
      return;
    }
    if (stage.running) return;
    stage.running = true;
    stage.start = 0;
    stage.frame = window.requestAnimationFrame(loop);
  }

  function stopLoop() {
    stage.running = false;
    if (stage.frame) window.cancelAnimationFrame(stage.frame);
    stage.frame = 0;
  }

  function bindPointer(canvas) {
    if (window.matchMedia("(pointer: coarse)").matches) return;
    canvas.parentElement.addEventListener(
      "pointermove",
      function (event) {
        if (reduceMotion.matches) return;
        var rect = canvas.getBoundingClientRect();
        stage.pointerTarget.x = ((event.clientX - rect.left) / rect.width - 0.5) * 2;
        stage.pointerTarget.y = ((event.clientY - rect.top) / rect.height - 0.5) * -2;
      },
      { passive: true }
    );
  }

  function init(canvas) {
    stage.canvas = canvas;
    var built = build(canvas);
    if (!built) return;
    stage.gl = built.gl;
    stage.uniforms = built.uniforms;
    stage.colors = palette();

    canvas.addEventListener("webglcontextlost", function (event) {
      event.preventDefault();
      stopLoop();
      canvas.classList.remove("is-live");
    });

    if (window.ResizeObserver) {
      new ResizeObserver(resize).observe(canvas);
    } else {
      window.addEventListener("resize", resize);
    }
    resize();

    if (window.IntersectionObserver) {
      new IntersectionObserver(function (entries) {
        stage.visible = entries[0].isIntersecting;
      }).observe(canvas);
    }

    bindPointer(canvas);
    draw(0);
    canvas.classList.add("is-live");
    stage.start = 0;
    startLoop();

    reduceMotion.addEventListener &&
      reduceMotion.addEventListener("change", function () {
        stage.start = 0;
        if (reduceMotion.matches) {
          stopLoop();
          draw(0);
        } else {
          startLoop();
        }
      });

    if (window.MutationObserver) {
      new MutationObserver(function () {
        stage.colors = palette();
        if (!stage.running) draw(0);
      }).observe(document.documentElement, {
        attributes: true,
        attributeFilter: ["data-theme"],
      });
    }
  }

  try {
    init(canvases[0]);
  } catch (error) {
    canvases[0].classList.remove("is-live");
  }
})();
