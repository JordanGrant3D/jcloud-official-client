/* jcloud web front end.
 *
 * The Zig side (client_gui.zig) renders the client screens into a small
 * component tree and pushes it here as JSON. This script turns that tree
 * into a conventional cloud-storage web UI and sends user actions back
 * through window.__jcloudQueue, which the Zig side drains every frame.
 *
 * Written for the WebKit engine bundled with Ultralight: plain ES5/ES6,
 * no optional chaining, no nullish coalescing, no replaceAll.
 */
(function () {
  'use strict';

  window.__jcloudQueue = [];
  var desiredFocusId = null;

  function send(action) {
    window.__jcloudQueue.push(action);
  }

  function el(tag, cls) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    return node;
  }

  function textNode(value) {
    return document.createTextNode(value === undefined || value === null ? '' : String(value));
  }

  function attr(node, name, value) {
    if (value !== undefined && value !== null && value !== '') node.setAttribute(name, String(value));
    return node;
  }

  /* ---------------------------------------------------------------- */
  /* Glyph + text helpers                                              */
  /* ---------------------------------------------------------------- */

  var GLYPH_FALLBACKS = {
    '\u25c6': '*'
  };

  function cleanText(value) {
    var s = value === undefined || value === null ? '' : String(value);
    for (var glyph in GLYPH_FALLBACKS) {
      if (Object.prototype.hasOwnProperty.call(GLYPH_FALLBACKS, glyph)) {
        s = s.split(glyph).join(GLYPH_FALLBACKS[glyph]);
      }
    }
    return s;
  }

  function appendRichText(parent, value) {
    var parts = cleanText(value).split('\u2713');
    for (var i = 0; i < parts.length; i++) {
      if (i > 0) parent.appendChild(el('span', 'check'));
      parent.appendChild(textNode(parts[i]));
    }
  }

  function isQr(value) {
    return /[\u2580-\u259f]/.test(value || '');
  }

  /* The Zig QR encoder emits half-block art (each character is two
   * vertical modules). Turn it into a crisp SVG instead of text. */
  function qrSvg(value) {
    var lines = value.split('\n');
    while (lines.length > 0 && lines[lines.length - 1].length === 0) lines.pop();
    var cols = 0;
    lines.forEach(function (line) { cols = Math.max(cols, line.length); });
    var rows = lines.length * 2;
    var rects = '';
    for (var y = 0; y < lines.length; y++) {
      var line = lines[y];
      for (var x = 0; x < line.length; x++) {
        var ch = line.charAt(x);
        if (ch === '\u2588' || ch === '\u2580') rects += '<rect x="' + x + '" y="' + (y * 2) + '" width="1" height="1"/>';
        if (ch === '\u2588' || ch === '\u2584') rects += '<rect x="' + x + '" y="' + (y * 2 + 1) + '" width="1" height="1"/>';
      }
    }
    var box = el('div', 'qr-card');
    box.innerHTML =
      '<svg class="qr-svg" viewBox="0 0 ' + cols + ' ' + rows + '" shape-rendering="crispEdges" xmlns="http://www.w3.org/2000/svg">' +
      '<rect width="' + cols + '" height="' + rows + '" fill="#ffffff"/><g fill="#0f172a">' + rects + '</g></svg>';
    return box;
  }

  /* Split a hint string such as "u upload · d download" into tokens. */
  function hintTokens(value) {
    return cleanText(value).split('\u00b7').map(function (part) {
      return part.replace(/^\s+|\s+$/g, '');
    }).filter(function (part) {
      return part.length > 0;
    });
  }

  var KEY_WORDS = { Esc: 1, Tab: 1, Enter: 1, F2: 1, Space: 1 };

  function appendHint(parent, token) {
    var hint = el('span', 'hint');
    var space = token.indexOf(' ');
    var head = space === -1 ? token : token.slice(0, space);
    var rest = space === -1 ? '' : token.slice(space + 1);
    var isKey = rest.length > 0 && (head.length <= 2 || KEY_WORDS[head]);
    if (isKey) {
      var key = el('kbd');
      key.appendChild(textNode(head));
      hint.appendChild(key);
      var label = el('span', 'label');
      label.appendChild(textNode(rest));
      hint.appendChild(label);
    } else {
      var plain = el('span', 'plain');
      plain.appendChild(textNode(token));
      hint.appendChild(plain);
    }
    parent.appendChild(hint);
  }

  /* ---------------------------------------------------------------- */
  /* Icons                                                             */
  /* ---------------------------------------------------------------- */

  var ICONS = {
    file: '<svg viewBox="0 0 24 24" fill="none" stroke="#4f46e5" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>',
    shared: '<svg viewBox="0 0 24 24" fill="none" stroke="#b45309" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="M8.6 10.7l6.8-4.4M8.6 13.3l6.8 4.4"/></svg>',
    folder: '<svg viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>'
  };

  function icon(kind) {
    var box = el('span', 'icon');
    box.innerHTML = ICONS[kind] || ICONS.file;
    return box;
  }

  /* ---------------------------------------------------------------- */
  /* Widget builders                                                   */
  /* ---------------------------------------------------------------- */

  function buildHeader(n) {
    var box = el('header', 'header');
    var brand = el('div', 'brand');
    brand.appendChild(el('span', 'logo'));
    var title = el('h1');
    title.appendChild(textNode(cleanText(n.title) || 'jcloud'));
    brand.appendChild(title);
    if (n.subtitle) {
      var sub = el('span', 'sub');
      sub.appendChild(textNode(cleanText(n.subtitle)));
      brand.appendChild(sub);
    }
    box.appendChild(brand);
    if (n.right) {
      var right = el('div', 'right');
      hintTokens(n.right).forEach(function (token) { appendHint(right, token); });
      box.appendChild(right);
    }
    return box;
  }

  function appendKeyValue(container, line) {
    var match = line.match(/^([A-Za-z][A-Za-z0-9 _\/.-]{0,30}):\s(.*)$/);
    if (!match) return false;
    var row = el('div', 'kv');
    var key = el('span', 'k');
    key.appendChild(textNode(match[1]));
    var value = el('span', 'v');
    appendRichText(value, match[2]);
    row.appendChild(key);
    row.appendChild(value);
    container.appendChild(row);
    return true;
  }

  function buildParagraph(n) {
    var box = el('div', 'paragraph');
    if (n.title) {
      var title = el('div', 'block-title');
      title.appendChild(textNode(cleanText(n.title)));
      box.appendChild(title);
    }
    var raw = n.text || '';
    if (isQr(raw)) {
      box.appendChild(qrSvg(raw));
      return box;
    }
    var content = el('div', 'para-content');
    raw.split('\n').forEach(function (line) {
      if (line.length === 0) {
        content.appendChild(el('div', 'spacer'));
        return;
      }
      if (appendKeyValue(content, line)) return;
      var row = el('div', 'line');
      appendRichText(row, line);
      content.appendChild(row);
    });
    box.appendChild(content);
    return box;
  }

  function buildInput(n) {
    var field = el('div', n.invalid ? 'field invalid' : 'field');
    if (n.label) {
      var label = el('label');
      label.appendChild(textNode(cleanText(n.label)));
      field.appendChild(label);
    }
    var input = el('input');
    input.type = n.password ? 'password' : 'text';
    attr(input, 'data-id', n.id);
    attr(input, 'placeholder', cleanText(n.placeholder));
    attr(input, 'autocomplete', 'off');
    attr(input, 'autocapitalize', 'off');
    attr(input, 'spellcheck', 'false');
    if (n.focused) attr(input, 'data-focused', '1');
    if (n.value) input.value = n.value;
    field.appendChild(input);
    if (n.error_message) {
      var error = el('div', 'error');
      error.appendChild(textNode(cleanText(n.error_message)));
      field.appendChild(error);
    }
    return field;
  }

  function buildButton(n) {
    var button = el('button', 'btn ' + (n.variant || 'secondary') + (n.focused ? ' focused' : ''));
    button.type = 'button';
    attr(button, 'data-id', n.id);
    attr(button, 'data-action', 'click');
    if (n.disabled) button.disabled = true;
    var label = el('span', 'btn-label');
    label.appendChild(textNode(cleanText(n.label)));
    button.appendChild(label);
    if (n.shortcut) {
      var key = el('kbd');
      key.appendChild(textNode(n.shortcut));
      button.appendChild(key);
    }
    return button;
  }

  function parseFileRow(value) {
    var match = value.match(/^(.*?)  \[(.*?)\]  \[(.*?)\]$/);
    if (!match) return { name: value, size: '', tag: '' };
    return { name: match[1], size: match[2], tag: match[3] };
  }

  function buildList(n) {
    var box = el('div', 'list');
    if (n.title) {
      var title = el('div', 'list-title');
      title.appendChild(textNode(cleanText(n.title)));
      box.appendChild(title);
    }
    var body = el('div', 'list-body');
    if (!n.rows || n.rows.length === 0) {
      var empty = el('div', 'list-empty');
      var big = el('div', 'big');
      big.appendChild(textNode('Nothing here yet'));
      var small = el('div');
      small.appendChild(textNode('Items you store will show up in this list.'));
      empty.appendChild(big);
      empty.appendChild(small);
      body.appendChild(empty);
    }
    (n.rows || []).forEach(function (row) {
      var info = parseFileRow(cleanText(row.text));
      var isDir = /\/$/.test(info.name);
      var isShared = /^shared by/i.test(info.tag);
      var item = el('div', row.selected ? 'file-row selected' : 'file-row');
      attr(item, 'data-id', row.id);
      attr(item, 'data-action', 'click');
      item.appendChild(icon(isDir ? 'folder' : isShared ? 'shared' : 'file'));
      var name = el('span', 'name');
      name.appendChild(textNode(info.name));
      item.appendChild(name);
      var meta = el('span', 'meta');
      if (info.size) {
        var size = el('span', 'chip size');
        size.appendChild(textNode(info.size));
        meta.appendChild(size);
      }
      if (info.tag) {
        var tag = el('span', isShared ? 'chip shared' : 'chip share');
        tag.appendChild(textNode(info.tag));
        meta.appendChild(tag);
      }
      item.appendChild(meta);
      body.appendChild(item);
    });
    box.appendChild(body);
    return box;
  }

  function buildGauge(n) {
    var ratio = typeof n.ratio === 'number' ? n.ratio : 0;
    var pct = Math.max(0, Math.min(100, ratio * 100));
    var box = el('div', ratio >= 0.9 ? 'gauge warn' : 'gauge');
    var head = el('div', 'head');
    var label = el('span', 'label');
    label.appendChild(textNode(cleanText(n.label) || 'Storage'));
    var percent = el('span', 'pct');
    var shown = pct > 0 && pct < 0.1 ? '<0.1' : pct.toFixed(pct > 0 && pct < 1 ? 1 : 0);
    percent.appendChild(textNode(shown + '%'));
    head.appendChild(label);
    head.appendChild(percent);
    box.appendChild(head);
    var track = el('div', 'track');
    var fill = el('div', 'fill');
    fill.style.width = pct + '%';
    track.appendChild(fill);
    box.appendChild(track);
    if (n.label) {
      var caption = el('div', 'caption');
      caption.appendChild(textNode(cleanText(n.label)));
      box.appendChild(caption);
    }
    return box;
  }

  function buildStatus(n) {
    var box = el('footer', 'status');
    (n.left || []).forEach(function (seg) {
      var text = cleanText(seg.text);
      if (seg.badge) {
        var badge = el('span', 'seg badge');
        badge.appendChild(textNode(text));
        box.appendChild(badge);
        return;
      }
      var span = el('span', 'seg');
      if (text.indexOf('\u25cf') === 0) {
        var dot = el('span', 'dot');
        if (/connected/i.test(text) && !/not connected/i.test(text)) dot.className = 'dot ok';
        span.appendChild(dot);
        text = text.replace(/^\u25cf\s*/, '');
      }
      span.appendChild(textNode(text));
      box.appendChild(span);
    });
    var right = el('div', 'right');
    (n.right_segments || []).forEach(function (seg) {
      hintTokens(seg.text).forEach(function (token) { appendHint(right, token); });
    });
    if (right.childNodes.length > 0) box.appendChild(right);
    return box;
  }

  function build(nodes, index) {
    var n = nodes[index];
    var node;
    switch (n.kind) {
      case 'root': node = el('div', 'root'); break;
      case 'rows': node = el('div', 'rows'); break;
      case 'cols': node = el('div', 'cols'); break;
      case 'cell': node = el('div', n.grow ? 'cell grow' : 'cell'); break;
      case 'header': node = buildHeader(n); break;
      case 'paragraph': node = buildParagraph(n); break;
      case 'input': node = buildInput(n); break;
      case 'button': node = buildButton(n); break;
      case 'list': node = buildList(n); break;
      case 'gauge': node = buildGauge(n); break;
      case 'status': node = buildStatus(n); break;
      default: node = el('div'); break;
    }
    (n.children || []).forEach(function (child) {
      node.appendChild(build(nodes, child));
    });
    return node;
  }

  /* ---------------------------------------------------------------- */
  /* Frame updates                                                     */
  /* ---------------------------------------------------------------- */

  window.jcloudRender = function (nodes) {
    var active = document.activeElement;
    var activeId = active && active.getAttribute ? active.getAttribute('data-id') : null;
    var wasInput = active && active.tagName === 'INPUT';
    var savedValue = wasInput ? active.value : null;
    var savedStart = null;
    var savedEnd = null;
    if (wasInput) {
      try {
        savedStart = active.selectionStart;
        savedEnd = active.selectionEnd;
      } catch (e) {}
    }

    var oldScrollers = document.querySelectorAll('.list-body');
    var scrolled = [];
    for (var i = 0; i < oldScrollers.length; i++) scrolled.push(oldScrollers[i].scrollTop);

    var root = build(nodes, 0);
    var app = document.getElementById('app');
    app.innerHTML = '';
    app.appendChild(root);

    var newScrollers = document.querySelectorAll('.list-body');
    for (var j = 0; j < newScrollers.length && j < scrolled.length; j++) {
      newScrollers[j].scrollTop = scrolled[j];
    }

    var target = null;
    if (desiredFocusId !== null) {
      target = document.querySelector('[data-id="' + desiredFocusId + '"]');
    }
    if (!target) target = document.querySelector('[data-focused="1"]');
    if (target && target.focus) {
      var sameInput = target.tagName === 'INPUT' && activeId !== null && target.getAttribute('data-id') === activeId;
      var treeValue = target.value;
      if (sameInput && savedValue !== null && treeValue.length > 0 && savedValue.indexOf(treeValue) === 0) {
        target.value = savedValue;
      }
      target.focus();
      if (sameInput && savedStart !== null) {
        try { target.setSelectionRange(savedStart, savedEnd); } catch (e) {}
      }
    }
    /* Keep desiredFocusId: as long as the user stays in a field, every
     * re-render must return focus there (not to the app's own focus). */
  };

  /* ---------------------------------------------------------------- */
  /* Event delegation                                                  */
  /* ---------------------------------------------------------------- */

  function findActionTarget(node, name) {
    while (node && node !== document) {
      if (node.getAttribute && node.getAttribute('data-id') !== null &&
          (!name || node.getAttribute('data-action') === name)) {
        return node;
      }
      node = node.parentNode;
    }
    return null;
  }

  document.addEventListener('mousedown', function (e) {
    var target = findActionTarget(e.target, null);
    if (!target) return;
    /* Remember what was clicked so focus survives the next re-render.
     * The app's own keyboard focus is left alone: driving it with
     * synthetic Tab presses fought the screen logic. */
    desiredFocusId = target.getAttribute('data-id');
  });

  /* Lists open/pick the row on a double click (the terminal screens
   * use Enter for this). */
  document.addEventListener('dblclick', function (e) {
    var node = e.target;
    while (node && node !== document) {
      if (node.className && (' ' + node.className + ' ').indexOf(' file-row ') !== -1) {
        e.preventDefault();
        send({ type: 'key', code: 'enter' });
        return;
      }
      node = node.parentNode;
    }
  });

  var lastClickAt = 0;
  document.addEventListener('click', function (e) {
    var target = findActionTarget(e.target, 'click');
    if (!target) return;
    e.preventDefault();
    /* The engine can re-deliver the same physical click to whatever
     * element replaces the old one after a re-render; act on it once. */
    var now = (new Date()).getTime();
    if (now - lastClickAt < 350) return;
    lastClickAt = now;
    send({ type: 'click', id: parseInt(target.getAttribute('data-id'), 10) });
    /* A folder opens on a single click, like a file manager. */
    var rowText = (target.querySelector('.name') || target).textContent || '';
    if (target.className && (' ' + target.className + ' ').indexOf(' file-row ') !== -1 &&
        /\/$/.test(rowText.replace(/\s+$/, ''))) {
      send({ type: 'key', code: 'enter' });
    }
  });

  document.addEventListener('input', function (e) {
    var target = e.target;
    if (!target || target.tagName !== 'INPUT') return;
    var id = target.getAttribute('data-id');
    if (id === null) return;
    send({ type: 'input', id: parseInt(id, 10), value: target.value });
  });

  var KEY_MAP = {
    ArrowUp: 'up', ArrowDown: 'down', ArrowLeft: 'left', ArrowRight: 'right',
    Home: 'home', End: 'end', PageUp: 'page_up', PageDown: 'page_down',
    Delete: 'delete', Backspace: 'backspace'
  };

  /* Some keys (notably Escape) arrive with key="Unidentified" and only
   * a keyCode; recover their names. */
  var KEYCODE_NAMES = {
    8: 'Backspace', 9: 'Tab', 13: 'Enter', 27: 'Escape',
    33: 'PageUp', 34: 'PageDown', 35: 'End', 36: 'Home',
    37: 'ArrowLeft', 38: 'ArrowUp', 39: 'ArrowRight', 40: 'ArrowDown',
    46: 'Delete', 113: 'F2'
  };

  function eventKey(e) {
    var key = e.key;
    if (key && key !== 'Unidentified') return key;
    var code = e.keyCode || e.which || 0;
    if (KEYCODE_NAMES[code]) return KEYCODE_NAMES[code];
    if (code >= 32 && code < 127) return String.fromCharCode(code).toLowerCase();
    return '';
  }

  document.addEventListener('keydown', function (e) {
    var inInput = e.target && e.target.tagName === 'INPUT';
    var key = eventKey(e);
    if (!key) return;
    if (key === 'Tab') {
      e.preventDefault();
      desiredFocusId = null;
      send({ type: 'key', code: e.shiftKey ? 'back_tab' : 'tab' });
      return;
    }
    if (key === 'Enter') {
      e.preventDefault();
      send({ type: 'key', code: 'enter' });
      return;
    }
    if (key === 'Escape') {
      e.preventDefault();
      desiredFocusId = null;
      send({ type: 'key', code: 'escape' });
      return;
    }
    if (key === 'F2') {
      e.preventDefault();
      send({ type: 'key', code: 'f2' });
      return;
    }
    if (e.ctrlKey && !inInput && key.toLowerCase() === 'c') {
      e.preventDefault();
      send({ type: 'key', code: 'char', char: 'c', ctrl: true });
      return;
    }
    if (inInput) return;
    if (KEY_MAP[key]) {
      e.preventDefault();
      send({ type: 'key', code: KEY_MAP[key] });
      return;
    }
    if (key.length === 1) {
      e.preventDefault();
      send({ type: 'key', code: 'char', char: key, ctrl: e.ctrlKey, shift: e.shiftKey, alt: e.altKey });
    }
  });

  window.addEventListener('resize', function () {
    send({ type: 'resize' });
  });
})();
