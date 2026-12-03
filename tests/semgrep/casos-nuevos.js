// Casos de las reglas de 2026: NoSQL, prototype pollution, SSTI (JS)
app.post('/a', (req, res) => { User.findOne(req.body); });           // L2 nosql (cuerpo entero)
app.post('/b', (req, res) => { db.c.find(req.query); });             // L3 nosql
const ok = User.findOne({ email: String(req.body.email) });          // L4 seguro (campo saneado)
_.merge(cfg, req.body);                                              // L5 prototype
_.defaultsDeep(o, req.query);                                        // L6 prototype
const h = Handlebars.compile(req.body.tpl);                          // L7 ssti-js
ejs.render(req.body.t, d);                                           // L8 ssti-js
