(function(){
  function rootFor(mount){
    if (mount.__ffRoot) return mount.__ffRoot;
    var host = document.createElement('div');
    host.className = 'ff-sandbox-host';
    mount.textContent = '';
    mount.appendChild(host);
    var root = host.attachShadow({ mode: 'open' });
    mount.__ffRoot = root;
    return root;
  }
  function render(markup, mount){
    var root = rootFor(mount);
    var frame = root.querySelector('iframe.ff-sandbox');
    if (!frame){
      frame = document.createElement('iframe');
      frame.className = 'ff-sandbox';
      frame.setAttribute('sandbox', 'allow-scripts');
      frame.setAttribute('referrerpolicy', 'no-referrer');
      root.appendChild(frame);
    }
    frame.srcdoc = '<!doctype html><meta charset="utf-8">'
      + '<base target="_blank"><link rel="stylesheet" href="/static/css/app.css">'
      + '<body style="margin:12px">' + markup;
    return frame;
  }
  window.FFSandbox = { render: render };
})();
