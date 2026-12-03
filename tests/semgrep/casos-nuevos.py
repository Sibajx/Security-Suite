from flask import render_template_string, request
import re
def a(): return render_template_string(f"<h1>{request.args.get('x')}</h1>")        # L3 ssti-py
def b(): return render_template_string("<h1>{{x}}</h1>", x=request.args.get('x'))  # L4 seguro
def c(): return re.compile(request.args["p"])                                      # L5 redos
def d(): return re.compile(r"^\d+$")                                               # L6 seguro
