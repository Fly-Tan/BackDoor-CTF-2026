(function(){
  var mk = document.getElementById('markup');
  var pv = document.getElementById('pv');
  var out = document.getElementById('out');

  var ALLOWED = ['h1','h2','h3','p','b','i','a','label','input','form','ul','li','style'];
  var chips = document.getElementById('allowed');
  if (chips) ALLOWED.forEach(function(t){
    var c = document.createElement('span'); c.className = 'chip'; c.textContent = '<' + t + '>'; chips.appendChild(c);
  });

  var count = document.getElementById('count');
  var saved = document.getElementById('saved');
  var DRAFT = 'ff:draft';
  var saveTimer;

  function paint(){
    var v = mk.value;
    if (count) count.textContent = v.length;
    if (!v.trim()){
      pv.innerHTML = '<div class="ff-empty">Nothing to preview yet — start typing on the left.</div>';
      pv.__ffRoot = null;
    } else {
      try { window.FFSandbox.render(v, pv); } catch(_){}
    }
  }

  function scheduleSave(){
    clearTimeout(saveTimer);
    saveTimer = setTimeout(function(){
      try { localStorage.setItem(DRAFT, mk.value); if (saved) saved.textContent = 'Draft saved'; } catch(_){}
    }, 600);
  }

  try { var d = localStorage.getItem(DRAFT); if (d && !mk.value) mk.value = d; } catch(_){}

  mk.addEventListener('input', function(){ paint(); scheduleSave(); });
  mk.addEventListener('keydown', function(e){
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter'){ e.preventDefault(); document.getElementById('f').requestSubmit(); }
  });

  var tb = document.getElementById('tb');
  if (tb) tb.addEventListener('click', function(e){
    var b = e.target.closest('button'); if (!b) return;
    var s = mk.selectionStart, en = mk.selectionEnd, v = mk.value;
    if (b.dataset.wrap){ var t = b.dataset.wrap;
      mk.value = v.slice(0,s) + '<'+t+'>' + v.slice(s,en) + '</'+t+'>' + v.slice(en);
    } else if (b.dataset.ins){
      mk.value = v.slice(0,s) + b.dataset.ins + v.slice(en);
    }
    mk.focus(); paint();
  });

  var tmpls = document.getElementById('tmpls');
  if (tmpls) tmpls.addEventListener('click', function(e){
    var t = e.target.closest('.tmpl'); if (!t) return;
    mk.value = t.dataset.tpl; mk.focus(); paint();
  });

  var reset = document.getElementById('reset');
  if (reset) reset.addEventListener('click', function(){
    mk.value = ''; out.textContent = '';
    if (saved) saved.textContent = '';
    try { localStorage.removeItem(DRAFT); } catch(_){}
    paint();
  });

  document.getElementById('f').addEventListener('submit', async function(e){
    e.preventDefault();
    out.textContent = 'Creating…';
    try {
      var r = await fetch('/api/forms', {
        method:'POST',
        headers:{'content-type':'application/x-www-form-urlencoded'},
        body:'markup=' + encodeURIComponent(mk.value)
      });
      var j = await r.json();
      out.innerHTML = '';
      var note = document.createElement('div'); note.className = 'note ok';
      note.innerHTML = '<span class="i">&#10003;</span><span>Preview ready at <a href="' + j.url + '">' + j.url + '</a>. '
        + '<button class="btn" id="send" type="button">Send to moderator</button></span>';
      out.appendChild(note);
      document.getElementById('send').addEventListener('click', function(){
        fetch(j.url + '/report', { method:'POST' });
        this.textContent = 'Sent for review';
        this.disabled = true;
      });
    } catch(_){ out.textContent = 'Something went wrong — try again.'; }
  });

  paint();
})();
