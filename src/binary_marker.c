/* binary_marker — a minimal binary extension.
 *
 * Its only job is to mark the fastk1 distribution as a binary (platlib)
 * distribution, so wheels that carry libfastk1.dylib/.so as package_data get
 * Root-Is-Purelib: false and pass auditwheel/PyPI platform-wheel rules.
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>

static PyObject *is_binary_distribution(PyObject *self, PyObject *args)
{
    (void)self;
    (void)args;
    Py_RETURN_TRUE;
}

static PyMethodDef marker_methods[] = {
    {"is_binary_distribution", is_binary_distribution, METH_NOARGS,
     "Always returns True — marks fastk1 as a binary (platlib) distribution."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef marker_module = {
    PyModuleDef_HEAD_INIT,
    "_fastk1_binary_marker",
    "Marks fastk1 as a binary (platlib) distribution.",
    -1,
    marker_methods
};

PyMODINIT_FUNC PyInit__fastk1_binary_marker(void)
{
    return PyModule_Create(&marker_module);
}
