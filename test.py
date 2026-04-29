from sympy import Symbol
from sympy.logic.boolalg import Not, And, to_nnf
from drakrun.analyzer.postprocessing.plugins.detection.expr import f, NotCondition, AndCondition, FieldCondition

# Our custom condition
custom = ((f.method == 'A') & (~((f.method == 'B') | f.method == 'C' )))
print(f'Custom condition: {custom}')
print(f'Type: {type(custom).__name__}')
print(f'MRO: {[c.__name__ for c in type(custom).__mro__]}')

# Check if it has the required sympy attributes
print(f'SymPy attributes:')
print(f'func: {getattr(custom, "func", None)}')
print(f'args: {getattr(custom, "args", None)}')

# Try calling to_nnf
try:
    nnf = to_nnf(custom)
    print(f'NNF result: {nnf}')
    print(f'NNF type: {type(nnf).__name__}')
except Exception as e:
    print(f'Error calling to_nnf: {e}')

# Check if our classes have _eval_nnf
print(f'n_eval_nnf methods:')
print(f'  NotCondition._eval_nnf: {hasattr(NotCondition, "_eval_nnf")}')
print(f'  AndCondition._eval_nnf: {hasattr(AndCondition, "_eval_nnf")}')
print(f'  FieldCondition._eval_nnf: {hasattr(FieldCondition, "_eval_nnf")}')
