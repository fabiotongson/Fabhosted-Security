// Sample frontend script containing a test obfuscated JS packer signature
(function() {
  const appName = "Portal";
  // Simulated injected packer signature for security scanner verification:
  const testPayload = "eval(function(p,a,c,k,e,d){return p}('0',1,1,'test'.split('|'),0,{}))";
  console.log(appName, testPayload.length);
})();
